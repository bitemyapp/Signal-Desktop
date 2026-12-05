// Copyright 2026 Aizome / Sekka contributors
// SPDX-License-Identifier: AGPL-3.0-only
//
// Typed IPC wire protocol between the headless Signal-Desktop core and the
// native Rust Aizome client (aizu).

export interface RpcRequest {
  id: number;
  method: string;
  params?: Record<string, unknown>;
}

export interface RpcResponse {
  id: number;
  ok: boolean;
  result?: unknown;
  error?: {
    code: string;
    message: string;
  };
}

export interface RpcEvent {
  event: string;
  data: unknown;
}

export interface WireConversation {
  id: string;
  kind: 'private' | 'group';
  title: string;
  profileName?: string;
  username?: string;
  e164?: string;
  aci?: string;
  color: string;
  avatarPath?: string;
  avatarKey?: string;
  avatarSize?: number;
  avatarVersion?: number;
  unreadCount: number;
  markedUnread: boolean;
  isPinned: boolean;
  isArchived: boolean;
  isMuted: boolean;
  muteExpiresAt?: number;
  isBlocked: boolean;
  isVerified: boolean;
  isNoteToSelf: boolean;
  isMessageRequest: boolean;
  expireTimer: number;
  lastMessage?: string;
  lastMessageTimestamp?: number;
  lastMessageStatus?: string;
  lastMessageAuthor?: string;
  draft?: string;
  draftTimestamp?: number;
  activeAt?: number;
  memberCount: number;
  about?: string;
  aboutEmoji?: string;
  members?: WireGroupMember[];
  typingUsers: string[];
}

export interface WireGroupMember {
  id: string;
  name: string;
  role: 'admin' | 'member';
  aci?: string;
  e164?: string;
  color: string;
  avatarPath?: string;
}

export interface WireAttachment {
  index: number;
  contentType: string;
  fileName?: string;
  size: number;
  width?: number;
  height?: number;
  caption?: string;
  isVoiceNote: boolean;
  durationMs?: number;
  path?: string;
  thumbnailPath?: string;
  localKey?: string;
  version?: number;
  pending: boolean;
  blurHash?: string;
}

export interface WireReaction {
  emoji: string;
  fromId: string;
  fromName: string;
  timestamp: number;
  isMe: boolean;
}

export interface WireQuote {
  id: number;
  authorId: string;
  authorName: string;
  text: string;
  hasAttachment: boolean;
  referencedMessageNotFound: boolean;
}

export interface WireLinkPreview {
  url: string;
  title?: string;
  description?: string;
  hasImage: boolean;
}

export interface WireMessage {
  id: string;
  conversationId: string;
  timestamp: number;
  receivedAt: number;
  serverTimestamp?: number;
  kind:
    | 'incoming'
    | 'outgoing'
    | 'group-v2-change'
    | 'call-history'
    | 'profile-change'
    | 'keychange'
    | 'verified-change'
    | 'timer-notification'
    | 'system';
  authorId: string;
  authorName: string;
  authorColor: string;
  body: string;
  isEdited: boolean;
  isDeleted: boolean;
  isViewOnce: boolean;
  expireTimer: number;
  expirationStartTimestamp?: number;
  status?: 'sending' | 'sent' | 'delivered' | 'read' | 'viewed' | 'error';
  errorText?: string;
  quote?: WireQuote;
  reactions: WireReaction[];
  attachments: WireAttachment[];
  linkPreviews: WireLinkPreview[];
  stickerEmoji?: string;
  isSticker: boolean;
  hasStoryReply: boolean;
  sendCount?: number;
  deliveredCount?: number;
  readCount?: number;
}

export interface WireSearchResult {
  message: WireMessage;
  conversationTitle: string;
  snippet: string;
}

export interface WireSafetyNumber {
  conversationId: string;
  number: string;
  verified: boolean;
}

export interface WireLinkingState {
  step: string;
  qrCodeUri?: string;
  error?: string;
}
