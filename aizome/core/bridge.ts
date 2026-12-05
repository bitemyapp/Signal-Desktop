// Copyright 2026 Aizome / Sekka contributors
// SPDX-License-Identifier: AGPL-3.0-only
//
// Headless Signal-Desktop core daemon for Aizu (Aizome's native Signal client).
// Runs Signal's official @signalapp/libsignal-client + @signalapp/sqlcipher +
// TypeScript messaging/sync/group/storage core in pure Node.js without Electron
// or Chromium, speaking line-delimited JSON-RPC over a private 0600 Unix socket.

import { installDomShims } from './shims/dom.ts';
installDomShims();

import * as fs from 'node:fs';
import * as fsp from 'node:fs/promises';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import * as crypto from 'node:crypto';
import * as readline from 'node:readline';

import {
  configureElectronShim,
  emitToRenderer,
  ipcMain,
} from './shims/electron.ts';
import { MainSQL } from '../../ts/sql/main.main.ts';
import * as attachments from '../../app/attachments.node.ts';
import { createLogger } from '../../ts/logging/log.std.ts';
import type {
  RpcEvent,
  RpcRequest,
  RpcResponse,
  WireAttachment,
  WireConversation,
  WireGroupMember,
  WireLinkPreview,
  WireMessage,
  WireQuote,
  WireReaction,
  WireSearchResult,
} from './protocol.ts';

const log = createLogger('aizome-bridge');

// Redirect raw console.log away from stdout when running in --stdio mode
const args = process.argv.slice(2);
let socketPath: string | null = null;
let stdioMode = false;
let assetsRoot = path.resolve(__dirname, '..');

for (let i = 0; i < args.length; i += 1) {
  if (args[i] === '--socket' && args[i + 1]) {
    socketPath = args[i + 1]!;
    i += 1;
  } else if (args[i] === '--stdio') {
    stdioMode = true;
  } else if (args[i] === '--assets-root' && args[i + 1]) {
    assetsRoot = path.resolve(args[i + 1]!);
    i += 1;
  }
}

if (stdioMode) {
  const toStderr = (...items: unknown[]) => {
    process.stderr.write(`[core] ${items.map(String).join(' ')}\n`);
  };
  console.log = toStderr;
  console.info = toStderr;
  console.debug = toStderr;
}

// Track transport writer
let writeLine: (line: string) => void = () => {};
let closeTransport: () => void = () => {};

function sendJson(obj: RpcResponse | RpcEvent): void {
  try {
    writeLine(`${JSON.stringify(obj)}\n`);
  } catch (err) {
    process.stderr.write(`[bridge] write failed: ${String(err)}\n`);
  }
}

function emitEvent(event: string, data: unknown): void {
  sendJson({ event, data });
}

// Runtime state
let mainSql: MainSQL | null = null;
let profileDir = '';
let coreLoaded = false;
let coreMounted = false;
let mountResolvers: Array<() => void> = [];
let shutdownResolver: ((err?: unknown) => void) | null = null;
let tempMediaDir: string | null = null;

// Dynamic exports loaded from ./preload-core.cjs
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let preloadApi: any = null;

function ensureTempMediaDir(): string {
  if (!tempMediaDir) {
    const base = process.env.XDG_RUNTIME_DIR || os.tmpdir();
    tempMediaDir = fs.mkdtempSync(path.join(base, 'aizu-media-'));
    try {
      fs.chmodSync(tempMediaDir, 0o700);
    } catch {
      // ignore on platforms without chmod
    }
  }
  return tempMediaDir;
}

function cleanupTempMediaDir(): void {
  if (tempMediaDir) {
    try {
      fs.rmSync(tempMediaDir, { recursive: true, force: true });
    } catch {
      // best effort
    }
    tempMediaDir = null;
  }
}

// Configure global bridge hooks before preload loads
globalThis.__aizomeSignalBridge = {
  onCoreMounted() {
    coreMounted = true;
    const resolvers = mountResolvers;
    mountResolvers = [];
    for (const r of resolvers) r();
  },
  onNotification(payload) {
    emitEvent('notification', payload);
  },
  onBadgeCount(count) {
    emitEvent('badgeCount', { count });
  },
  onReadyForShutdown(error) {
    shutdownResolver?.(error);
    shutdownResolver = null;
  },
};

function readJsonFileSafe<T>(filePath: string, fallback: T): T {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8')) as T;
  } catch {
    return fallback;
  }
}

function findRepoAsset(...segments: string[]): string {
  const candidates = [
    path.join(assetsRoot, ...segments),
    path.join(__dirname, ...segments),
    path.join(__dirname, '..', ...segments),
    path.join(__dirname, '..', '..', '..', ...segments),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return candidates[0]!;
}

function buildRendererConfig(userDataPath: string): {
  rendererConfig: Record<string, unknown>;
  localeMessages: Record<string, unknown>;
  countryDisplayNames: Record<string, Record<string, string>>;
  version: string;
} {
  const pkg = readJsonFileSafe<{ productName?: string; version?: string }>(
    findRepoAsset('package.json'),
    { productName: 'Signal', version: '8.37.0' }
  );
  const defCfg = readJsonFileSafe<Record<string, unknown>>(
    findRepoAsset('config', 'default.json'),
    {}
  );
  const prodCfg = readJsonFileSafe<Record<string, unknown>>(
    findRepoAsset('config', 'production.json'),
    {}
  );
  const localProdCfg = readJsonFileSafe<Record<string, unknown>>(
    findRepoAsset('config', 'local-production.json'),
    {}
  );
  const rawDnsFallback = readJsonFileSafe<unknown>(
    findRepoAsset('build', 'dns-fallback.json'),
    []
  );
  const dnsFallback = Array.isArray(rawDnsFallback) ? rawDnsFallback : [];
  const compactEn = readJsonFileSafe<Record<string, unknown>>(
    findRepoAsset('build', 'compact-locales', 'en.json'),
    {}
  );
  const fullEn =
    Object.keys(compactEn).length > 0
      ? compactEn
      : readJsonFileSafe<Record<string, unknown>>(
          findRepoAsset('_locales', 'en', 'messages.json'),
          {}
        );
  const countryNames = readJsonFileSafe<Record<string, Record<string, string>>>(
    findRepoAsset('build', 'country-display-names.json'),
    {}
  );

  const merged = { ...defCfg, ...prodCfg, ...localProdCfg };
  const cdn = (merged.cdn as Record<string, string>) ?? {};
  const now = Date.now();
  const buildCreation =
    typeof merged.buildCreation === 'number' && merged.buildCreation > 0
      ? merged.buildCreation
      : now;
  const buildExpiration =
    typeof merged.buildExpiration === 'number' && merged.buildExpiration > 0
      ? merged.buildExpiration
      : now + 90 * 24 * 60 * 60 * 1000;

  const version = pkg.version ?? '8.37.0';
  const rendererConfig: Record<string, unknown> = {
    name: pkg.productName ?? 'Signal',
    resolvedTranslationsLocale: 'en',
    resolvedTranslationsLocaleDirection: 'ltr',
    hourCyclePreference: 'UnknownPreference',
    preferredSystemLocales: ['en-US', 'en'],
    localeOverride: null,
    version,
    buildCreation,
    buildExpiration,
    challengeUrl: merged.challengeUrl,
    serverUrl: merged.serverUrl ?? 'https://chat.signal.org',
    storageUrl: merged.storageUrl ?? 'https://storage.signal.org',
    updatesUrl: merged.updatesUrl ?? 'https://updates2.signal.org/desktop',
    resourcesUrl: merged.resourcesUrl ?? 'https://updates2.signal.org',
    cdnUrl0: cdn['0'] ?? 'https://cdn.signal.org',
    cdnUrl2: cdn['2'] ?? 'https://cdn2.signal.org',
    cdnUrl3: cdn['3'] ?? 'https://cdn3.signal.org',
    certificateAuthority: merged.certificateAuthority,
    environment: 'production',
    isMockTestEnvironment: false,
    ciMode: false,
    ciForceUnprocessed: false,
    devTools: false,
    dnsFallback,
    disableIPv6: false,
    disableScreenSecurity: false,
    nodeVersion: process.versions.node,
    hostname: os.hostname(),
    osRelease: os.release(),
    osVersion: os.version(),
    appInstance: undefined,
    proxyUrl: process.env.HTTPS_PROXY || process.env.https_proxy || undefined,
    contentProxyUrl:
      merged.contentProxyUrl ?? 'http://contentproxy.signal.org:443',
    sfuUrl: merged.sfuUrl ?? 'https://sfu.voip.signal.org/',
    reducedMotionSetting: false,
    registrationChallengeUrl: merged.registrationChallengeUrl,
    serverPublicParams: merged.serverPublicParams,
    serverTrustRoots: merged.serverTrustRoots ?? [],
    stripePublishableKey: merged.stripePublishableKey,
    genericServerPublicParams: merged.genericServerPublicParams,
    backupServerPublicParams: merged.backupServerPublicParams,
    theme: 'dark',
    appStartInitialSpellcheckSetting: false,
    crashDumpsPath: path.join(userDataPath, 'Crashpad'),
    homePath: os.homedir(),
    installPath: __dirname,
    userDataPath,
    isMainWindowFullScreen: false,
    isMainWindowMaximized: false,
  };

  return {
    rendererConfig,
    localeMessages: fullEn,
    countryDisplayNames: countryNames,
    version,
  };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function getWin(): any {
  return globalThis as Record<string, unknown>;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function resolveConversationTitle(attrs: any): string {
  if (!attrs) return 'Unknown';
  const ourId = getWin().ConversationController?.getOurConversationId?.();
  if (ourId && attrs.id === ourId) return 'Note to Self';
  if (attrs.type === 'group') {
    return attrs.name || 'Unnamed Group';
  }
  if (attrs.nickname?.fullName) return attrs.nickname.fullName;
  if (attrs.name) return attrs.name;
  if (attrs.profileFullName) return attrs.profileFullName;
  if (attrs.profileName) {
    return attrs.profileFamilyName
      ? `${attrs.profileName} ${attrs.profileFamilyName}`
      : attrs.profileName;
  }
  if (attrs.username) return `@${attrs.username}`;
  if (attrs.e164) return attrs.e164;
  return attrs.aci || attrs.id || 'Unknown';
}

function toUint(v: unknown, fallback = 0): number {
  const n = typeof v === 'number' ? v : Number(v);
  if (!Number.isFinite(n) || n < 0) return fallback;
  return Math.trunc(n);
}

function toOptionalUint(v: unknown): number | undefined {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return undefined;
  return Math.trunc(v);
}

function durationSecondsToMs(v: unknown): number | undefined {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) return undefined;
  return Math.round(v * 1000);
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function serializeConversation(convo: any, includeMembers = false): WireConversation {
  const attrs = convo?.attributes ?? convo;
  const ourId = getWin().ConversationController?.getOurConversationId?.();
  const isNoteToSelf = Boolean(ourId && attrs.id === ourId);
  const now = Date.now();
  const muteExpiresAt =
    typeof attrs.muteExpiresAt === 'number' ? attrs.muteExpiresAt : undefined;
  const isMuted = Boolean(
    muteExpiresAt && (muteExpiresAt === Number.POSITIVE_INFINITY || muteExpiresAt > now)
  );
  const avatar = attrs.profileAvatar || attrs.avatar || null;
  const memberIds: string[] = Array.isArray(attrs.membersV2)
    ? attrs.membersV2.map((m: { aci?: string; id?: string }) => m.aci || m.id || '')
    : Array.isArray(attrs.members)
      ? attrs.members
      : [];

  let members: WireGroupMember[] | undefined;
  if (includeMembers && attrs.type === 'group') {
    const rawMembers = Array.isArray(attrs.membersV2) ? attrs.membersV2 : [];
    members = rawMembers
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      .map((m: any) => {
        const aci = m.aci || m.serviceId;
        const c = aci
          ? getWin().ConversationController?.get?.(aci)
          : undefined;
        const ca = c?.attributes;
        return {
          id: ca?.id ?? aci ?? '',
          name: ca ? resolveConversationTitle(ca) : aci ?? 'Member',
          role: m.role === 2 || m.role === 'ADMINISTRATOR' ? 'admin' : 'member',
          aci,
          e164: ca?.e164,
          color: ca?.color || 'ultramarine',
          avatarPath: ca?.profileAvatar?.path || ca?.avatar?.path,
        } satisfies WireGroupMember;
      })
      .filter((m: WireGroupMember) => Boolean(m.id));
  }

  // Typing users from Redux state if present
  const typingUsers: string[] = [];
  try {
    const reduxConvo =
      getWin().reduxStore?.getState?.()?.conversations?.conversationLookup?.[attrs.id];
    if (reduxConvo?.typingContact?.name) {
      typingUsers.push(String(reduxConvo.typingContact.name));
    }
  } catch {
    // ignore
  }

  return {
    id: String(attrs.id),
    kind: attrs.type === 'group' ? 'group' : 'private',
    title: resolveConversationTitle(attrs),
    profileName: attrs.profileFullName || attrs.profileName || undefined,
    username: attrs.username || undefined,
    e164: attrs.e164 || undefined,
    aci: attrs.aci || attrs.serviceId || undefined,
    color: String(attrs.color || 'ultramarine'),
    avatarPath: avatar?.path || undefined,
    avatarKey: avatar?.localKey || undefined,
    avatarSize: toOptionalUint(avatar?.size),
    avatarVersion: toOptionalUint(avatar?.version),
    unreadCount: toUint(attrs.unreadCount, 0),
    markedUnread: Boolean(attrs.markedUnread),
    isPinned: typeof attrs.inbox_position === 'number' && attrs.inbox_position > 0,
    isArchived: Boolean(attrs.isArchived),
    isMuted,
    muteExpiresAt: toOptionalUint(muteExpiresAt),
    isBlocked: Boolean(attrs.isBlocked),
    isVerified: attrs.verified === 2,
    isNoteToSelf,
    isMessageRequest: Boolean(attrs.messageRequest),
    expireTimer: toUint(attrs.expireTimer, 0),
    lastMessage: typeof attrs.lastMessage === 'string' ? attrs.lastMessage : undefined,
    lastMessageTimestamp:
      toOptionalUint(attrs.timestamp) ?? toOptionalUint(attrs.active_at),
    lastMessageStatus:
      typeof attrs.lastMessageStatus === 'string'
        ? attrs.lastMessageStatus
        : undefined,
    lastMessageAuthor:
      typeof attrs.lastMessageAuthor === 'string'
        ? attrs.lastMessageAuthor
        : undefined,
    draft: typeof attrs.draft === 'string' ? attrs.draft : undefined,
    draftTimestamp: toOptionalUint(attrs.draftTimestamp),
    activeAt: toOptionalUint(attrs.active_at),
    memberCount: attrs.type === 'group' ? memberIds.length : 2,
    about: typeof attrs.about === 'string' ? attrs.about : undefined,
    aboutEmoji: typeof attrs.aboutEmoji === 'string' ? attrs.aboutEmoji : undefined,
    members,
    typingUsers,
  };
}

function lookupAuthorInfo(
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  msg: any
): { id: string; name: string; color: string } {
  const cc = getWin().ConversationController;
  const ourConvo = cc?.getOurConversation?.();
  if (msg.type === 'outgoing') {
    return {
      id: ourConvo?.id ?? 'me',
      name: 'You',
      color: ourConvo?.attributes?.color ?? 'ultramarine',
    };
  }
  const serviceId = msg.sourceServiceId || msg.sourceUuid || msg.sourceAci;
  const directConvo =
    (serviceId && cc?.get?.(serviceId)) ||
    (msg.source && cc?.get?.(msg.source));
  if (directConvo?.attributes) {
    return {
      id: String(directConvo.attributes.id),
      name: resolveConversationTitle(directConvo.attributes),
      color: String(directConvo.attributes.color || 'ultramarine'),
    };
  }
  const fallbackConvo = msg.conversationId && cc?.get?.(msg.conversationId);
  if (fallbackConvo?.attributes && fallbackConvo.attributes.type !== 'group') {
    return {
      id: String(fallbackConvo.attributes.id),
      name: resolveConversationTitle(fallbackConvo.attributes),
      color: String(fallbackConvo.attributes.color || 'ultramarine'),
    };
  }
  return {
    id: String(serviceId || msg.source || 'unknown'),
    name: String(msg.source || 'Unknown'),
    color: 'ultramarine',
  };
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function computeMessageStatus(msg: any): WireMessage['status'] {
  if (msg.type !== 'outgoing') return undefined;
  if (Array.isArray(msg.errors) && msg.errors.length > 0) return 'error';
  if (msg.sendStateByConversationId) {
    const states = Object.values(msg.sendStateByConversationId) as Array<{
      status?: string;
    }>;
    if (states.some(s => s?.status === 'Failed')) return 'error';
    if (states.some(s => s?.status === 'Viewed')) return 'viewed';
    if (states.some(s => s?.status === 'Read')) return 'read';
    if (states.some(s => s?.status === 'Delivered')) return 'delivered';
    if (states.some(s => s?.status === 'Sent')) return 'sent';
    if (states.some(s => s?.status === 'Pending')) return 'sending';
  }
  if (msg.read_by && msg.read_by.length > 0) return 'read';
  if (msg.delivered_to && msg.delivered_to.length > 0) return 'delivered';
  if (msg.delivered && msg.delivered > 0) return 'delivered';
  if (msg.sent_to && msg.sent_to.length > 0) return 'sent';
  if (msg.sent) return 'sent';
  return 'sending';
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function serializeMessage(raw: any): WireMessage {
  const msg = raw?.attributes ?? raw;
  const author = lookupAuthorInfo(msg);
  const ourId = getWin().ConversationController?.getOurConversationId?.();
  const ourAci = preloadApi?.itemStorage?.user?.getAci?.();

  let kind: WireMessage['kind'] = 'system';
  switch (msg.type) {
    case 'incoming':
      kind = 'incoming';
      break;
    case 'outgoing':
      kind = 'outgoing';
      break;
    case 'group-v2-change':
      kind = 'group-v2-change';
      break;
    case 'call-history':
      kind = 'call-history';
      break;
    case 'profile-change':
      kind = 'profile-change';
      break;
    case 'keychange':
      kind = 'keychange';
      break;
    case 'verified-change':
      kind = 'verified-change';
      break;
    case 'timer-notification':
      kind = 'timer-notification';
      break;
    default:
      kind = 'system';
  }

  let body = typeof msg.body === 'string' ? msg.body : '';
  if (!body && kind === 'group-v2-change') {
    body = 'Group updated';
  } else if (!body && kind === 'call-history') {
    body = msg.callHistoryDetails?.wasIncoming ? 'Incoming call' : 'Outgoing call';
  } else if (!body && kind === 'keychange') {
    body = 'Safety number changed';
  } else if (!body && kind === 'timer-notification') {
    const secs = Number(msg.expirationTimerUpdate?.expireTimer ?? 0);
    body =
      secs > 0
        ? `Disappearing messages set to ${formatDuration(secs)}`
        : 'Disappearing messages turned off';
  } else if (!body && kind === 'verified-change') {
    body = msg.verified ? 'Marked as verified' : 'Marked as unverified';
  }

  const wireAttachments: WireAttachment[] = Array.isArray(msg.attachments)
    ? // eslint-disable-next-line @typescript-eslint/no-explicit-any
      msg.attachments.map((att: any, index: number) => ({
        index,
        contentType: String(att.contentType || 'application/octet-stream'),
        fileName: att.fileName || undefined,
        size: toUint(att.size, 0),
        width: toOptionalUint(att.width),
        height: toOptionalUint(att.height),
        caption: typeof att.caption === 'string' ? att.caption : undefined,
        isVoiceNote: Boolean(att.flags && (att.flags & 1) !== 0),
        durationMs: durationSecondsToMs(att.duration),
        path: att.path || undefined,
        thumbnailPath: att.thumbnail?.path || undefined,
        localKey: att.localKey || undefined,
        version: toOptionalUint(att.version),
        pending: Boolean(att.pending),
        blurHash: typeof att.blurHash === 'string' ? att.blurHash : undefined,
      }))
    : [];

  const wireReactions: WireReaction[] = Array.isArray(msg.reactions)
    ? // eslint-disable-next-line @typescript-eslint/no-explicit-any
      msg.reactions.map((r: any) => {
        const fromId = String(r.fromId || '');
        const cc = getWin().ConversationController;
        const c = cc?.get?.(fromId);
        const isMe = Boolean(
          (ourId && fromId === ourId) || (ourAci && fromId === ourAci)
        );
        return {
          emoji: String(r.emoji || ''),
          fromId,
          fromName: isMe
            ? 'You'
            : c?.attributes
              ? resolveConversationTitle(c.attributes)
              : fromId,
          timestamp: toUint(r.timestamp, 0),
          isMe,
        };
      })
    : [];

  let quote: WireQuote | undefined;
  if (msg.quote) {
    const cc = getWin().ConversationController;
    const qaId = msg.quote.authorAci || msg.quote.author || '';
    const qc = cc?.get?.(qaId);
    const isMe = Boolean(
      (ourId && qc?.id === ourId) || (ourAci && qaId === ourAci)
    );
    quote = {
      id: toUint(msg.quote.id, 0),
      authorId: String(qc?.id || qaId),
      authorName: isMe
        ? 'You'
        : qc?.attributes
          ? resolveConversationTitle(qc.attributes)
          : String(qaId || 'Unknown'),
      text: String(msg.quote.text || ''),
      hasAttachment:
        Array.isArray(msg.quote.attachments) && msg.quote.attachments.length > 0,
      referencedMessageNotFound: Boolean(msg.quote.referencedMessageNotFound),
    };
  }

  const linkPreviews: WireLinkPreview[] = Array.isArray(msg.preview)
    ? // eslint-disable-next-line @typescript-eslint/no-explicit-any
      msg.preview.map((p: any) => ({
        url: String(p.url || ''),
        title: typeof p.title === 'string' ? p.title : undefined,
        description: typeof p.description === 'string' ? p.description : undefined,
        hasImage: Boolean(p.image?.path),
      }))
    : [];

  const isDeleted = Boolean(msg.deletedForEveryone || msg.type === 'deleted');
  if (isDeleted) {
    body = '';
  }

  return {
    id: String(msg.id),
    conversationId: String(msg.conversationId),
    timestamp: toUint(msg.sent_at || msg.timestamp || msg.received_at, 0),
    receivedAt: toUint(msg.received_at || msg.sent_at, 0),
    serverTimestamp: toOptionalUint(msg.serverTimestamp),
    kind,
    authorId: author.id,
    authorName: author.name,
    authorColor: author.color,
    body,
    isEdited: Boolean(msg.editHistory && msg.editHistory.length > 0),
    isDeleted,
    isViewOnce: Boolean(msg.isViewOnce),
    expireTimer: toUint(msg.expireTimer, 0),
    expirationStartTimestamp: toOptionalUint(msg.expirationStartTimestamp),
    status: computeMessageStatus(msg),
    errorText:
      Array.isArray(msg.errors) && msg.errors.length > 0
        ? String(msg.errors[0]?.message || msg.errors[0]?.name || 'Send failed')
        : undefined,
    quote,
    reactions: wireReactions,
    attachments: wireAttachments,
    linkPreviews,
    stickerEmoji: msg.sticker?.data?.emoji || undefined,
    isSticker: Boolean(msg.sticker),
    hasStoryReply: Boolean(msg.storyId),
  };
}

function formatDuration(secs: number): string {
  if (secs < 60) return `${secs}s`;
  if (secs < 3600) return `${Math.round(secs / 60)}m`;
  if (secs < 86400) return `${Math.round(secs / 3600)}h`;
  if (secs < 604800) return `${Math.round(secs / 86400)}d`;
  return `${Math.round(secs / 604800)}w`;
}

// Subscribe to live Signal-Desktop Redux + Whisper events and push coalesced updates to Rust
function attachLiveObservers(): void {
  const win = getWin();
  const store = win.reduxStore;
  if (!store) return;

  let prevSocketStatus = '';
  let prevInstallerStep = '';
  let prevInstallerQr = '';
  const dirtyConversations = new Set<string>();
  let convoFlushTimer: ReturnType<typeof setTimeout> | null = null;

  const scheduleConversationFlush = (id: string) => {
    dirtyConversations.add(id);
    if (!convoFlushTimer) {
      convoFlushTimer = setTimeout(() => {
        convoFlushTimer = null;
        const ids = Array.from(dirtyConversations);
        dirtyConversations.clear();
        const batch: WireConversation[] = [];
        for (const cid of ids) {
          const c = win.ConversationController?.get?.(cid);
          if (c) batch.push(serializeConversation(c));
        }
        if (batch.length > 0) {
          emitEvent('conversationsUpdated', { conversations: batch });
        }
      }, 60);
    }
  };

  // Track message map references per conversation so we detect added/updated/deleted messages
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let prevMessagesById: Record<string, any> =
    store.getState()?.conversations?.messagesLookup ?? {};
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let prevConvosById: Record<string, any> =
    store.getState()?.conversations?.conversationLookup ?? {};

  store.subscribe(() => {
    try {
      const state = store.getState();

      // 1. Socket status updates
      const sock = preloadApi?.getSocketStatus?.();
      const sockJson = JSON.stringify(sock ?? {});
      if (sockJson !== prevSocketStatus) {
        prevSocketStatus = sockJson;
        emitEvent('socketStatus', sock ?? {});
      }

      // 2. Installer / QR linking updates
      const inst = state?.installer;
      if (inst) {
        const step = String(inst.step ?? '');
        const qr = String(inst.qrCode ?? inst.provisioningUri ?? '');
        if (step !== prevInstallerStep || qr !== prevInstallerQr) {
          prevInstallerStep = step;
          prevInstallerQr = qr;
          emitEvent('linkingState', {
            step,
            qrCodeUri: qr || undefined,
            error: inst.error ? String(inst.error) : undefined,
          });
        }
      }

      // 3. Conversation list updates
      const nextConvos = state?.conversations?.conversationLookup ?? {};
      if (nextConvos !== prevConvosById) {
        for (const id of Object.keys(nextConvos)) {
          if (nextConvos[id] !== prevConvosById[id]) {
            scheduleConversationFlush(id);
          }
        }
        prevConvosById = nextConvos;
      }

      // 4. Message updates
      const nextMsgs = state?.conversations?.messagesLookup ?? {};
      if (nextMsgs !== prevMessagesById) {
        for (const id of Object.keys(nextMsgs)) {
          if (nextMsgs[id] !== prevMessagesById[id]) {
            const m = win.MessageCache?.getById?.(id) ?? nextMsgs[id];
            if (m) {
              const wire = serializeMessage(m);
              emitEvent(prevMessagesById[id] ? 'messageUpdated' : 'messageAdded', {
                message: wire,
              });
              scheduleConversationFlush(wire.conversationId);
            }
          }
        }
        for (const id of Object.keys(prevMessagesById)) {
          if (!nextMsgs[id]) {
            const old = prevMessagesById[id];
            emitEvent('messageRemoved', {
              id,
              conversationId: String(old?.conversationId ?? ''),
            });
          }
        }
        prevMessagesById = nextMsgs;
      }
    } catch (err) {
      log.error('Redux observer error', err);
    }
  });

  // Signal-Desktop's Redux reducer drops MESSAGES_ADDED / MESSAGE_CHANGED when
  // no conversation is opened in Signal's React UI (state.messagesByConversation
  // stays empty). Hook the live action creators and MessageCache.saveMessage
  // directly so incoming messages, sent/delivery/read receipt updates, edits,
  // reactions, and deletions always stream to Aizu in real time.
  const seenLiveMessageIds = new Set<string>();
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const emitLiveMessage = (raw: any, forceKind?: 'messageAdded' | 'messageUpdated') => {
    try {
      const attrs = raw?.attributes ?? raw;
      if (!attrs || !attrs.id || !attrs.conversationId || attrs.type === 'story') {
        return;
      }
      const id = String(attrs.id);
      const wire = serializeMessage(attrs);
      const event =
        forceKind ?? (seenLiveMessageIds.has(id) ? 'messageUpdated' : 'messageAdded');
      seenLiveMessageIds.add(id);
      if (seenLiveMessageIds.size > 4000) {
        const first = seenLiveMessageIds.values().next().value;
        if (first !== undefined) seenLiveMessageIds.delete(first);
      }
      emitEvent(event, { message: wire });
      scheduleConversationFlush(wire.conversationId);
    } catch (err) {
      log.error('Live message emit error', err);
    }
  };

  const convActions = win.reduxActions?.conversations;
  if (convActions && !convActions.__aizuHooked) {
    convActions.__aizuHooked = true;

    if (typeof convActions.messagesAdded === 'function') {
      const origMessagesAdded = convActions.messagesAdded;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      convActions.messagesAdded = (payload: any) => {
        if (Array.isArray(payload?.messages)) {
          for (const m of payload.messages) {
            emitLiveMessage(m, 'messageAdded');
          }
        }
        return origMessagesAdded(payload);
      };
    }

    if (typeof convActions.messageChanged === 'function') {
      const origMessageChanged = convActions.messageChanged;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      convActions.messageChanged = (id: string, conversationId: string, data: any) => {
        const target = data ?? win.MessageCache?.getById?.(id);
        if (target) {
          emitLiveMessage(target, 'messageUpdated');
        }
        return origMessageChanged(id, conversationId, data);
      };
    }

    if (typeof convActions.messageDeleted === 'function') {
      const origMessageDeleted = convActions.messageDeleted;
      convActions.messageDeleted = (id: string, conversationId: string) => {
        try {
          seenLiveMessageIds.delete(String(id));
          emitEvent('messageRemoved', {
            id: String(id),
            conversationId: String(conversationId ?? ''),
          });
          if (conversationId) {
            scheduleConversationFlush(String(conversationId));
          }
        } catch (err) {
          log.error('Live messageDeleted emit error', err);
        }
        return origMessageDeleted(id, conversationId);
      };
    }
  }

  const msgCache = win.MessageCache;
  if (msgCache && typeof msgCache.saveMessage === 'function' && !msgCache.__aizuHooked) {
    msgCache.__aizuHooked = true;
    const origSaveMessage = msgCache.saveMessage.bind(msgCache);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    msgCache.saveMessage = async (message: any, options?: any) => {
      const result = await origSaveMessage(message, options);
      emitLiveMessage(message);
      return result;
    };
  }

  // Also observe Whisper events for immediate incoming messages & typing
  const whisper = win.Whisper?.events;
  if (whisper?.on) {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    whisper.on('message', (msg: any) => {
      if (msg) {
        const wire = serializeMessage(msg);
        emitEvent('messageAdded', { message: wire });
        scheduleConversationFlush(wire.conversationId);
      }
    });
  }
}

async function waitForCoreMount(timeoutMs = 60_000): Promise<void> {
  if (coreMounted) return;
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for Signal core startup (${timeoutMs}ms)`));
    }, timeoutMs);
    mountResolvers.push(() => {
      clearTimeout(timer);
      resolve();
    });
  });
}

async function resolveDecryptedFile(opts: {
  rootDir: string;
  relativePath: string;
  localKey?: string;
  size?: number;
  version?: number;
  ext?: string;
}): Promise<{ path: string; size: number }> {
  const abs = path.join(opts.rootDir, opts.relativePath);
  const exists = fs.existsSync(abs);
  if (!exists) {
    throw new Error(`Media file not found on disk: ${opts.relativePath}`);
  }

  // Unencrypted legacy v0/v1 file (no localKey)
  if (!opts.localKey) {
    const st = await fsp.stat(abs);
    return { path: abs, size: st.size };
  }

  // Decrypt V2 locally-encrypted Signal attachment into private 0700 runtime cache
  const cacheDir = ensureTempMediaDir();
  const hash = crypto
    .createHash('sha256')
    .update(abs)
    .update(opts.localKey)
    .digest('hex')
    .slice(0, 32);
  const safeExt = opts.ext ? opts.ext.replace(/[^a-zA-Z0-9.]/g, '') : '';
  const outPath = path.join(cacheDir, `${hash}${safeExt}`);
  if (fs.existsSync(outPath)) {
    const st = await fsp.stat(outPath);
    return { path: outPath, size: st.size };
  }

  const data = await attachments.readAndDecryptDataFromDisk({
    absolutePath: abs,
    keysBase64: opts.localKey,
    size: opts.size ?? 0,
  });
  await fsp.writeFile(outPath, data, { mode: 0o600 });
  return { path: outPath, size: data.byteLength };
}

function extensionForMime(mime?: string, fileName?: string): string {
  if (fileName) {
    const ext = path.extname(fileName);
    if (ext && ext.length <= 8) return ext;
  }
  switch (mime) {
    case 'image/jpeg':
      return '.jpg';
    case 'image/png':
      return '.png';
    case 'image/webp':
      return '.webp';
    case 'image/gif':
      return '.gif';
    case 'video/mp4':
      return '.mp4';
    case 'audio/aac':
    case 'audio/mp4':
      return '.m4a';
    case 'audio/ogg':
      return '.ogg';
    case 'audio/mpeg':
      return '.mp3';
    case 'application/pdf':
      return '.pdf';
    default:
      return '.bin';
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function markConversationFullyRead(convo: any, conversationId: string): Promise<void> {
  if (convo.get?.('markedUnread') && typeof convo.setMarkedUnread === 'function') {
    convo.setMarkedUnread(false);
  }
  const lastMessage = await preloadApi.DataReader.getLastConversationMessage({
    conversationId,
  });
  const now = Date.now();
  const readTarget = lastMessage
    ? {
        received_at: Math.max(Number(lastMessage.received_at || 0), now),
        sent_at: Number(lastMessage.sent_at || lastMessage.timestamp || now),
      }
    : { received_at: now, sent_at: now };

  await convo.markRead(readTarget, { sendReadReceipts: true });

  // Refresh unreadCount immediately instead of waiting on ConversationModel's
  // 300ms throttledUpdateUnread so subsequent getConversation / sidebar flushes
  // observe the persisted zero count instead of reverting the UI badge.
  const unreadOpts = {
    storyId: undefined,
    includeStoryReplies: convo.attributes?.type !== 'group',
  };
  const [unreadCount, unreadMentionsCount] = await Promise.all([
    preloadApi.DataReader.getTotalUnreadForConversation(conversationId, unreadOpts),
    preloadApi.DataReader.getTotalUnreadMentionsOfMeForConversation(conversationId, unreadOpts),
  ]);
  if (
    convo.get?.('unreadCount') !== unreadCount ||
    convo.get?.('unreadMentionsCount') !== unreadMentionsCount
  ) {
    convo.set?.({ unreadCount, unreadMentionsCount });
    await preloadApi.DataWriter.updateConversation(convo.attributes);
  }
}

async function handleRpc(req: RpcRequest): Promise<unknown> {
  const p = req.params ?? {};

  switch (req.method) {
    case 'ping':
      return { pong: true, pid: process.pid, node: process.version };

    case 'init': {
      if (coreLoaded) {
        throw new Error('Core already initialized');
      }
      const nextProfileDir = String(p.profileDir ?? '');
      const hexKey = String(p.hexKey ?? '');
      const offlineOnly = Boolean(p.offlineOnly);
      if (!nextProfileDir) throw new Error('Missing profileDir');
      if (!/^[0-9a-fA-F]{64}$/.test(hexKey)) {
        throw new Error('Invalid SQLCipher hex key format (expected 64 hex chars)');
      }

      profileDir = nextProfileDir;
      fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });
      fs.mkdirSync(path.join(profileDir, 'sql'), { recursive: true, mode: 0o700 });
      fs.mkdirSync(path.join(profileDir, 'logs'), { recursive: true, mode: 0o700 });
      fs.mkdirSync(path.join(profileDir, 'attachments.noindex'), {
        recursive: true,
        mode: 0o700,
      });

      const cfgBundle = buildRendererConfig(profileDir);
      if (offlineOnly) {
        cfgBundle.rendererConfig.serverUrl = 'https://127.0.0.1:9';
        cfgBundle.rendererConfig.storageUrl = 'https://127.0.0.1:9';
      }

      configureElectronShim({
        profileDir,
        appRootDir: __dirname,
        version: cfgBundle.version,
        rendererConfig: cfgBundle.rendererConfig,
        localeMessages: cfgBundle.localeMessages,
        countryDisplayNames: cfgBundle.countryDisplayNames,
      });

      // Initialize Signal-Desktop's official MainSQL worker pool
      mainSql = new MainSQL();
      await mainSql.initialize({
        appVersion: cfgBundle.version,
        configDir: profileDir,
        key: hexKey,
        logger: log,
      });

      // Wire SQL IPC channels directly to MainSQL without importing Electron's user_config
      const sqlRef = mainSql;
      ipcMain.handle('sql-channel:read', async (_event, callName, serialized) => {
        try {
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          const value = await (sqlRef as any).sqlReadSerialized(callName, serialized);
          return { ok: true, value };
        } catch (error) {
          return { ok: false, error };
        }
      });
      ipcMain.handle('sql-channel:write', async (_event, callName, serialized) => {
        try {
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          const value = await (sqlRef as any).sqlWriteSerialized(callName, serialized);
          return { ok: true, value };
        } catch (error) {
          return { ok: false, error };
        }
      });
      ipcMain.handle('sql-channel:remove-db', () => sqlRef.removeDB());
      ipcMain.handle('erase-sql-key', () => undefined);
      ipcMain.handle('pause-sql-writes', () => sqlRef.pauseWriteAccess());
      ipcMain.handle('resume-sql-writes', () => sqlRef.resumeWriteAccess());

      // Register minimal attachment erase handlers expected by preload
      for (const ch of [
        'erase-attachments',
        'erase-stickers',
        'erase-temp',
        'erase-drafts',
        'erase-downloads',
        'cleanup-orphaned-attachments',
        'ensure-file-permissions',
      ]) {
        ipcMain.handle(ch, async () => undefined);
      }

      // Now load Signal-Desktop's official preload core bundle
      // eslint-disable-next-line @typescript-eslint/no-require-imports
      const mod = require('./preload-core.cjs');
      preloadApi = mod.coreApi ?? mod.default ?? mod;
      coreLoaded = true;

      // Signal-Desktop's background.html invokes window.startApp() after preload completes
      const startAppFn = getWin().startApp;
      if (typeof startAppFn === 'function') {
        void Promise.resolve(startAppFn()).catch((err: unknown) => {
          process.stderr.write(`[aizome-core] startApp error: ${String(err)}\n`);
        });
      }

      await waitForCoreMount(60_000);
      attachLiveObservers();

      // Let ConversationController finish initial hydration
      const win = getWin();
      const ourConvo = win.ConversationController?.getOurConversation?.();
      const ourAci = preloadApi?.itemStorage?.user?.getAci?.();
      const linked = Boolean(ourAci && ourConvo);
      const conversations = (win.ConversationController?.getAll?.() ?? [])
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        .filter((c: any) => Boolean(c?.attributes?.id))
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        .map((c: any) => serializeConversation(c));

      return {
        status: linked ? 'linked' : 'unlinked',
        signalVersion: cfgBundle.version,
        selfId: ourConvo?.id ?? null,
        selfAci: ourAci ?? null,
        selfTitle: ourConvo ? resolveConversationTitle(ourConvo.attributes) : null,
        conversationCount: conversations.length,
        socketStatus: preloadApi?.getSocketStatus?.() ?? {},
      };
    }

    case 'listConversations': {
      const win = getWin();
      const all = win.ConversationController?.getAll?.() ?? [];
      const conversations: WireConversation[] = all
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        .filter((c: any) => Boolean(c?.attributes?.id))
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        .map((c: any) => serializeConversation(c));

      // Sort: pinned first, then most recent activity
      conversations.sort((a, b) => {
        if (a.isPinned !== b.isPinned) return a.isPinned ? -1 : 1;
        const ta = a.activeAt ?? a.lastMessageTimestamp ?? 0;
        const tb = b.activeAt ?? b.lastMessageTimestamp ?? 0;
        return tb - ta;
      });
      return { conversations };
    }

    case 'getConversation': {
      const id = String(p.id ?? '');
      const c = getWin().ConversationController?.get?.(id);
      if (!c) throw new Error(`Conversation not found: ${id}`);
      return { conversation: serializeConversation(c, true) };
    }

    case 'getMessages': {
      const conversationId = String(p.conversationId ?? '');
      const limit = Math.min(Math.max(Number(p.limit ?? 60), 1), 200);
      const beforeTimestamp =
        typeof p.beforeTimestamp === 'number' ? p.beforeTimestamp : undefined;
      const rows =
        (await preloadApi.DataReader.getOlderMessagesByConversation({
          conversationId,
          limit,
          receivedAt: beforeTimestamp,
          includeStoryReplies: false,
          storyId: undefined,
        })) ?? [];
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const messages = rows.map((r: any) => serializeMessage(r));
      // Sort chronologically ascending (oldest -> newest)
      messages.sort(
        (a: WireMessage, b: WireMessage) =>
          a.receivedAt - b.receivedAt || a.timestamp - b.timestamp
      );
      return { messages, hasMore: rows.length >= limit };
    }

    case 'sendMessage': {
      const conversationId = String(p.conversationId ?? '');
      const body = typeof p.body === 'string' ? p.body : '';
      const quoteMessageId =
        typeof p.quoteMessageId === 'string' ? p.quoteMessageId : undefined;
      const filePaths = Array.isArray(p.attachmentPaths)
        ? (p.attachmentPaths as string[])
        : [];

      const convo = getWin().ConversationController?.get?.(conversationId);
      if (!convo) throw new Error(`Conversation not found: ${conversationId}`);

      // Build quote if replying
      let quote: unknown = undefined;
      if (quoteMessageId) {
        const target =
          getWin().MessageCache?.getById?.(quoteMessageId) ??
          (await preloadApi.getMessageById(quoteMessageId));
        if (target) {
          const ta = target.attributes ?? target;
          quote = {
            id: ta.sent_at || ta.timestamp,
            authorAci:
              ta.type === 'outgoing'
                ? preloadApi.itemStorage.user.getAci()
                : ta.sourceServiceId || ta.sourceUuid,
            author: ta.source,
            text: ta.body || '',
            attachments: [],
          };
        }
      }

      // Stage local file attachments using Signal-Desktop's official attachment writer
      const stagedAttachments: Array<Record<string, unknown>> = [];
      const attRoot = attachments.getAttachmentsPath(profileDir);
      for (const fp of filePaths) {
        const data = await fsp.readFile(fp);
        const written = await attachments.writeNewAttachmentData({
          data: new Uint8Array(data.buffer, data.byteOffset, data.byteLength),
          getAbsoluteAttachmentPath: (rel: string) => path.join(attRoot, rel),
        });
        const ext = path.extname(fp).toLowerCase();
        const contentType = mimeForExt(ext);
        stagedAttachments.push({
          ...written,
          fileName: path.basename(fp),
          contentType,
          size: data.byteLength,
        });
      }

      const sent = await convo.enqueueMessageForSend({
        attachments: stagedAttachments,
        body: body || undefined,
        quote,
      });

      return { message: sent ? serializeMessage(sent) : null };
    }

    case 'editMessage': {
      const conversationId = String(p.conversationId ?? '');
      const messageId = String(p.messageId ?? '');
      const body = String(p.body ?? '');
      await preloadApi.sendEditedMessage(conversationId, {
        body,
        preview: [],
        targetMessageId: messageId,
      });
      return { ok: true };
    }

    case 'deleteMessage': {
      const messageId = String(p.messageId ?? '');
      const forEveryone = Boolean(p.forEveryone);
      const win = getWin();
      if (forEveryone) {
        await win.reduxStore.dispatch(
          win.reduxActions.conversations.deleteMessagesForEveryone([messageId])
        );
      } else {
        await win.reduxStore.dispatch(
          win.reduxActions.conversations.deleteMessages([messageId])
        );
      }
      return { ok: true };
    }

    case 'sendReaction': {
      const messageId = String(p.messageId ?? '');
      const emoji = String(p.emoji ?? '');
      const remove = Boolean(p.remove);
      await preloadApi.enqueueReactionForSend({ emoji, messageId, remove });
      return { ok: true };
    }

    case 'markRead': {
      const conversationId = String(p.conversationId ?? '');
      const convo = getWin().ConversationController?.get?.(conversationId);
      if (!convo) throw new Error(`Conversation not found: ${conversationId}`);
      await markConversationFullyRead(convo, conversationId);
      return { ok: true };
    }

    case 'sendTyping': {
      const conversationId = String(p.conversationId ?? '');
      const started = Boolean(p.started);
      const convo = getWin().ConversationController?.get?.(conversationId);
      if (convo?.sendTypingMessage) {
        await convo.sendTypingMessage(started);
      }
      return { ok: true };
    }

    case 'setConversationState': {
      const id = String(p.id ?? '');
      const win = getWin();
      const convo = win.ConversationController?.get?.(id);
      if (!convo) throw new Error(`Conversation not found: ${id}`);

      if (typeof p.pinned === 'boolean') {
        await win.reduxStore.dispatch(
          win.reduxActions.conversations.setPinned(id, p.pinned)
        );
      }
      if (typeof p.archived === 'boolean') {
        if (p.archived) {
          win.reduxStore.dispatch(win.reduxActions.conversations.onArchive(id));
        } else {
          win.reduxStore.dispatch(win.reduxActions.conversations.onMoveToInbox(id));
        }
      }
      if (typeof p.mutedUntil === 'number') {
        await win.reduxStore.dispatch(
          win.reduxActions.conversations.setMuteExpiration(id, p.mutedUntil)
        );
      }
      if (typeof p.markedUnread === 'boolean') {
        if (p.markedUnread) {
          if (typeof convo.setMarkedUnread === 'function') {
            convo.setMarkedUnread(true);
          } else {
            win.reduxActions.conversations.onMarkUnread(id);
          }
        } else {
          await markConversationFullyRead(convo, id);
        }
      }
      if (typeof p.expireTimer === 'number') {
        await convo.updateExpirationTimer(p.expireTimer, {
          reason: 'aizuUserChange',
          version: undefined,
        });
      }
      if (typeof p.draft === 'string') {
        convo.set({
          draft: p.draft || undefined,
          draftTimestamp: p.draft ? Date.now() : undefined,
        });
        await preloadApi.DataWriter.updateConversation(convo.attributes);
      }
      return { conversation: serializeConversation(convo) };
    }

    case 'searchMessages': {
      const query = String(p.query ?? '').trim();
      const conversationId =
        typeof p.conversationId === 'string' && p.conversationId
          ? p.conversationId
          : undefined;
      const limit = Math.min(Math.max(Number(p.limit ?? 50), 1), 150);
      if (!query) return { results: [] };

      const raw = await preloadApi.DataReader.searchMessages({
        query,
        conversationId,
        options: { limit },
        filterByUnread: false,
      });

      const rows = Array.isArray(raw) ? raw : raw?.messages ?? [];
      const results: WireSearchResult[] = rows.map(
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        (row: any) => {
          const message = serializeMessage(row);
          const c = getWin().ConversationController?.get?.(message.conversationId);
          return {
            message,
            conversationTitle: c
              ? resolveConversationTitle(c.attributes)
              : message.conversationId,
            snippet: String(row.snippet || message.body || ''),
          };
        }
      );
      return { results };
    }

    case 'getConversationMedia': {
      const conversationId = String(p.conversationId ?? '');
      const kind = String(p.kind ?? 'media');
      const limit = Math.min(Math.max(Number(p.limit ?? 60), 1), 200);
      const rows =
        (await preloadApi.DataReader.getOlderMessagesByConversation({
          conversationId,
          limit: 250,
          includeStoryReplies: false,
          storyId: undefined,
          requireVisualMediaAttachments: kind === 'media' ? true : undefined,
          requireFileAttachments: kind === 'documents' ? true : undefined,
        })) ?? [];
      const items: Array<{
        messageId: string;
        timestamp: number;
        authorName: string;
        attachment?: WireAttachment;
        link?: WireLinkPreview;
      }> = [];
      for (const r of rows) {
        const msg = serializeMessage(r);
        if (kind === 'links') {
          for (const link of msg.linkPreviews) {
            items.push({
              messageId: msg.id,
              timestamp: msg.timestamp,
              authorName: msg.authorName,
              link,
            });
          }
        } else {
          for (const att of msg.attachments) {
            const isMedia =
              att.contentType.startsWith('image/') ||
              att.contentType.startsWith('video/');
            if ((kind === 'media' && isMedia) || (kind === 'documents' && !isMedia)) {
              items.push({
                messageId: msg.id,
                timestamp: msg.timestamp,
                authorName: msg.authorName,
                attachment: att,
              });
            }
          }
        }
        if (items.length >= limit) break;
      }
      return { items };
    }

    case 'getMetrics': {
      const mem = process.memoryUsage();
      return {
        pid: process.pid,
        rssBytes: mem.rss,
        heapUsedBytes: mem.heapUsed,
        uptimeSecs: process.uptime(),
      };
    }

    case 'resolveAttachment': {
      const messageId = String(p.messageId ?? '');
      const index = Number(p.attachmentIndex ?? 0);
      const thumb = Boolean(p.thumbnail);
      const msg =
        getWin().MessageCache?.getById?.(messageId) ??
        (await preloadApi.getMessageById(messageId));
      if (!msg) throw new Error(`Message not found: ${messageId}`);
      const attrs = msg.attributes ?? msg;
      const att = attrs.attachments?.[index];
      if (!att) throw new Error(`Attachment ${index} not found on message`);

      const target = thumb && att.thumbnail?.path ? att.thumbnail : att;
      if (!target.path) {
        // Trigger download if pending
        if (att.pending && getWin().reduxActions?.conversations?.kickOffAttachmentDownload) {
          getWin().reduxStore.dispatch(
            getWin().reduxActions.conversations.kickOffAttachmentDownload({
              messageId,
            })
          );
        }
        return { pending: true };
      }

      const attRoot = attachments.getAttachmentsPath(profileDir);
      const resolved = await resolveDecryptedFile({
        rootDir: attRoot,
        relativePath: target.path,
        localKey: target.localKey,
        size: target.size,
        version: target.version,
        ext: extensionForMime(target.contentType || att.contentType, att.fileName),
      });
      return {
        pending: false,
        path: resolved.path,
        size: resolved.size,
        contentType: target.contentType || att.contentType || 'application/octet-stream',
        fileName: att.fileName,
      };
    }

    case 'resolveAvatar': {
      const conversationId = String(p.conversationId ?? '');
      const convo = getWin().ConversationController?.get?.(conversationId);
      if (!convo) return { path: null };
      const avatar = convo.attributes.profileAvatar || convo.attributes.avatar;
      if (!avatar?.path) return { path: null };
      const attRoot = attachments.getAttachmentsPath(profileDir);
      const resolved = await resolveDecryptedFile({
        rootDir: attRoot,
        relativePath: avatar.path,
        localKey: avatar.localKey,
        size: avatar.size,
        version: avatar.version,
        ext: '.jpg',
      });
      return { path: resolved.path, size: resolved.size };
    }

    case 'getSafetyNumber': {
      const conversationId = String(p.conversationId ?? '');
      const win = getWin();
      await win.reduxStore.dispatch(
        win.reduxActions.safetyNumber.generateSafetyNumber(conversationId)
      );
      const record =
        win.reduxStore.getState()?.safetyNumber?.contacts?.[conversationId];
      const convo = win.ConversationController?.get?.(conversationId);
      return {
        conversationId,
        number: String(record?.safetyNumber ?? ''),
        verified: Boolean(convo?.attributes?.verified === 2),
      };
    }

    case 'setVerified': {
      const conversationId = String(p.conversationId ?? '');
      const convo = getWin().ConversationController?.get?.(conversationId);
      if (!convo) throw new Error(`Conversation not found: ${conversationId}`);
      await convo.toggleVerified();
      return { verified: Boolean(convo.attributes.verified === 2) };
    }

    case 'retryMessage': {
      const messageId = String(p.messageId ?? '');
      const win = getWin();
      await win.reduxStore.dispatch(
        win.reduxActions.conversations.retryMessageSend(messageId)
      );
      return { ok: true };
    }

    case 'startLinking': {
      const win = getWin();
      win.reduxStore.dispatch(win.reduxActions.installer.startInstaller());
      const inst = win.reduxStore.getState()?.installer;
      return {
        step: String(inst?.step ?? ''),
        qrCodeUri: inst?.qrCode || inst?.provisioningUri || undefined,
      };
    }

    case 'cancelLinking': {
      const win = getWin();
      win.reduxStore.dispatch(win.reduxActions.installer.cancelInstall());
      return { ok: true };
    }

    case 'setWindowFocus': {
      emitToRenderer('set-window-focus', Boolean(p.focused));
      return { ok: true };
    }

    case 'getSocketStatus': {
      return preloadApi?.getSocketStatus?.() ?? {};
    }

    case 'shutdown': {
      await gracefulShutdown();
      setImmediate(() => {
        closeTransport();
        process.exit(0);
      });
      return { ok: true };
    }

    default:
      throw new Error(`Unknown RPC method: ${req.method}`);
  }
}

function mimeForExt(ext: string): string {
  switch (ext) {
    case '.png':
      return 'image/png';
    case '.jpg':
    case '.jpeg':
      return 'image/jpeg';
    case '.webp':
      return 'image/webp';
    case '.gif':
      return 'image/gif';
    case '.mp4':
      return 'video/mp4';
    case '.webm':
      return 'video/webm';
    case '.mp3':
      return 'audio/mpeg';
    case '.ogg':
      return 'audio/ogg';
    case '.m4a':
      return 'audio/mp4';
    case '.pdf':
      return 'application/pdf';
    case '.txt':
    case '.md':
      return 'text/plain';
    default:
      return 'application/octet-stream';
  }
}

let shuttingDown = false;
async function gracefulShutdown(): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;

  try {
    if (coreMounted) {
      await Promise.race([
        new Promise<void>(resolve => {
          shutdownResolver = () => resolve();
          emitToRenderer('get-ready-for-shutdown');
        }),
        new Promise<void>(resolve => setTimeout(resolve, 4000)),
      ]);
    }
  } catch {
    // best effort
  }

  try {
    if (mainSql) {
      await Promise.race([
        mainSql.close(),
        new Promise<void>(resolve => setTimeout(resolve, 3000)),
      ]);
      mainSql = null;
    }
  } catch {
    // best effort
  }

  cleanupTempMediaDir();
}

function attachLineReader(input: NodeJS.ReadableStream): void {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  rl.on('line', async line => {
    if (!line.trim()) return;
    let req: RpcRequest;
    try {
      req = JSON.parse(line) as RpcRequest;
    } catch (err) {
      sendJson({
        id: -1,
        ok: false,
        error: { code: 'PARSE_ERROR', message: String(err) },
      });
      return;
    }

    try {
      const result = await handleRpc(req);
      sendJson({ id: req.id, ok: true, result });
    } catch (err: unknown) {
      const errObj = err as { code?: string; name?: string; message?: string };
      const message = errObj?.message || String(err);
      const code =
        message.includes('SQLITE_NOTADB') || message.includes('not a database')
          ? 'SQLITE_NOTADB'
          : errObj?.code || errObj?.name || 'INTERNAL_ERROR';
      sendJson({ id: req.id, ok: false, error: { code, message } });
    }
  });

  rl.on('close', async () => {
    await gracefulShutdown();
    process.exit(0);
  });
}

process.on('SIGTERM', async () => {
  await gracefulShutdown();
  process.exit(0);
});
process.on('SIGINT', async () => {
  await gracefulShutdown();
  process.exit(0);
});
process.on('uncaughtException', err => {
  process.stderr.write(`[aizome-core uncaughtException] ${err?.stack || err}\n`);
  emitEvent('coreError', { message: String(err?.message || err) });
});
process.on('unhandledRejection', reason => {
  process.stderr.write(`[aizome-core unhandledRejection] ${String(reason)}\n`);
});

if (socketPath) {
  const sock = net.createConnection(socketPath, () => {
    writeLine = line => {
      if (!sock.destroyed) sock.write(line);
    };
    closeTransport = () => sock.end();
    attachLineReader(sock);
    emitEvent('hello', { protocolVersion: 1, pid: process.pid });
  });
  sock.on('error', err => {
    process.stderr.write(`[aizome-core] socket error: ${err.message}\n`);
    process.exit(1);
  });
} else {
  writeLine = line => process.stdout.write(line);
  closeTransport = () => {};
  attachLineReader(process.stdin);
  emitEvent('hello', { protocolVersion: 1, pid: process.pid });
}
