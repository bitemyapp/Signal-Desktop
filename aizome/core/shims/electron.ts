// Copyright 2026 Aizome / Sekka contributors
// SPDX-License-Identifier: AGPL-3.0-only
//
// In-process replacement for Electron APIs used by Signal-Desktop's core.
// Wires SQL calls directly to Signal-Desktop's real MainSQL worker pool
// (@signalapp/sqlcipher) and DNS/config/locale/settings directly to Node.js.

import { EventEmitter } from 'node:events';
import * as dns from 'node:dns/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import * as fs from 'node:fs';

export interface ElectronShimConfig {
  profileDir: string;
  appRootDir: string;
  version: string;
  rendererConfig: Record<string, unknown>;
  localeMessages: Record<string, unknown>;
  countryDisplayNames: Record<string, Record<string, string>>;
  onBadgeCount?: (count: number) => void;
  onReadyForShutdown?: (error?: unknown) => void;
}

type InvokeHandler = (
  event: { sender: unknown },
  ...args: unknown[]
) => unknown | Promise<unknown>;

interface SharedElectronBus {
  ipcMainEmitter: EventEmitter;
  ipcRendererEmitter: EventEmitter;
  invokeHandlers: Map<string, InvokeHandler>;
  settingsStore: Map<string, unknown>;
  shimConfig: ElectronShimConfig;
}

const g = globalThis as { __aizomeElectronBus?: SharedElectronBus };
if (!g.__aizomeElectronBus) {
  const ipcMainEmitter = new EventEmitter();
  const ipcRendererEmitter = new EventEmitter();
  ipcMainEmitter.setMaxListeners(200);
  ipcRendererEmitter.setMaxListeners(200);
  g.__aizomeElectronBus = {
    ipcMainEmitter,
    ipcRendererEmitter,
    invokeHandlers: new Map<string, InvokeHandler>(),
    settingsStore: new Map<string, unknown>([
      ['themeSetting', 'system'],
      ['mediaPermissions', false],
      ['mediaCameraPermissions', false],
      ['spellCheck', false],
      ['hideMenuBar', false],
      ['systemTraySetting', 'DoNotUseSystemTray'],
      ['contentProtection', false],
      ['localeOverride', null],
      ['autoUpdate', false],
    ]),
    shimConfig: {
      profileDir: path.join(os.tmpdir(), 'aizu-signal-unconfigured'),
      appRootDir: process.cwd(),
      version: '8.37.0',
      rendererConfig: {},
      localeMessages: {},
      countryDisplayNames: {},
    },
  };
}

const bus = g.__aizomeElectronBus;
const { ipcMainEmitter, ipcRendererEmitter, invokeHandlers, settingsStore } =
  bus;

export function configureElectronShim(cfg: ElectronShimConfig): void {
  bus.shimConfig = cfg;
  fs.mkdirSync(path.join(cfg.profileDir, 'logs'), { recursive: true });
  fs.mkdirSync(path.join(cfg.profileDir, 'temp'), { recursive: true });
}

export function getElectronShimConfig(): ElectronShimConfig {
  return bus.shimConfig;
}

export function emitToRenderer(channel: string, ...args: unknown[]): void {
  const evt = { sender: ipcRenderer };
  ipcRendererEmitter.emit(channel, evt, ...args);
}

const dummySender = {
  send(channel: string, ...args: unknown[]) {
    emitToRenderer(channel, ...args);
  },
};

export const ipcMain = {
  handle(channel: string, listener: InvokeHandler) {
    invokeHandlers.set(channel, listener);
  },
  removeHandler(channel: string) {
    invokeHandlers.delete(channel);
  },
  on(channel: string, listener: (...args: unknown[]) => void) {
    ipcMainEmitter.on(channel, listener);
    return this;
  },
  once(channel: string, listener: (...args: unknown[]) => void) {
    ipcMainEmitter.once(channel, listener);
    return this;
  },
  removeListener(channel: string, listener: (...args: unknown[]) => void) {
    ipcMainEmitter.removeListener(channel, listener);
    return this;
  },
  removeAllListeners(channel?: string) {
    ipcMainEmitter.removeAllListeners(channel);
    return this;
  },
};

// Built-in default handlers for non-SQL Signal-Desktop IPC channels
function handleBuiltinSync(channel: string): { handled: boolean; value: unknown } {
  switch (channel) {
    case 'get-config':
      return { handled: true, value: bus.shimConfig.rendererConfig };
    case 'locale-data':
      return { handled: true, value: bus.shimConfig.localeMessages };
    case 'country-display-names':
      return { handled: true, value: bus.shimConfig.countryDisplayNames };
    case 'get-user-data-path':
      return { handled: true, value: bus.shimConfig.profileDir };
    case 'OS.getClassName':
      return { handled: true, value: 'linux' };
    case 'native-theme:init':
      return {
        handled: true,
        value: {
          shouldUseDarkColors: true,
          shouldUseHighContrastColors: false,
          shouldUseInvertedColorScheme: false,
        },
      };
    default:
      return { handled: false, value: undefined };
  }
}

async function handleBuiltinInvoke(
  channel: string,
  args: unknown[]
): Promise<{ handled: boolean; value: unknown }> {
  if (channel.startsWith('settings:get:')) {
    const key = channel.slice('settings:get:'.length);
    return { handled: true, value: settingsStore.get(key) };
  }
  if (channel.startsWith('settings:set:')) {
    const key = channel.slice('settings:set:'.length);
    settingsStore.set(key, args[0]);
    return { handled: true, value: args[0] };
  }

  switch (channel) {
    case 'net.resolveHost': {
      const hostname = String(args[0] ?? '');
      const queryType = String(args[1] ?? 'A');
      try {
        if (queryType === 'AAAA') {
          const addrs = await dns.resolve6(hostname);
          return {
            handled: true,
            value: {
              endpoints: addrs.map(address => ({ address, family: 'ipv6' })),
            },
          };
        }
        const addrs = await dns.resolve4(hostname);
        return {
          handled: true,
          value: {
            endpoints: addrs.map(address => ({ address, family: 'ipv4' })),
          },
        };
      } catch {
        const res = await dns.lookup(hostname, { all: true });
        return {
          handled: true,
          value: {
            endpoints: res.map(r => ({
              address: r.address,
              family: r.family === 6 ? 'ipv6' : 'ipv4',
            })),
          },
        };
      }
    }
    case 'getZoomFactor':
      return { handled: true, value: 1 };
    case 'getMainWindowStats':
      return {
        handled: true,
        value: { isMaximized: false, isFullScreen: false },
      };
    case 'getMenuOptions':
      return { handled: true, value: {} };
    case 'get-auto-launch':
      return { handled: true, value: false };
    case 'set-auto-launch':
      return { handled: true, value: false };
    case 'get-media-access-status':
      return { handled: true, value: 'not-determined' };
    case 'crash-reports:get-count':
      return { handled: true, value: 0 };
    case 'crash-reports:write-to-log':
    case 'crash-reports:erase':
    case 'cleanup-downloads':
    case 'delete-all-logs':
    case 'executeMenuRole':
    case 'windows-notifications:clear-all':
    case 'windows-notifications:show':
      return { handled: true, value: undefined };
    case 'OptionalResourceService:getData': {
      const name = String(args[0] ?? '');
      if (name.startsWith('emoji-index-')) {
        return { handled: true, value: Buffer.from('[]') };
      }
      return { handled: true, value: undefined };
    }
    case 'updater/force-check':
    case 'start-update':
      return { handled: true, value: undefined };
    default:
      return { handled: false, value: undefined };
  }
}

export const ipcRenderer = {
  async invoke(channel: string, ...args: unknown[]): Promise<unknown> {
    const handler = invokeHandlers.get(channel);
    if (handler) {
      return handler({ sender: dummySender }, ...args);
    }
    const builtin = await handleBuiltinInvoke(channel, args);
    if (builtin.handled) {
      return builtin.value;
    }
    return undefined;
  },

  send(channel: string, ...args: unknown[]): void {
    if (channel === 'set-badge-count' || channel === 'update-tray-icon') {
      const count = Number(args[0] ?? 0);
      bus.shimConfig.onBadgeCount?.(count);
      globalThis.__aizomeSignalBridge?.onBadgeCount?.(count);
    } else if (channel === 'now-ready-for-shutdown') {
      bus.shimConfig.onReadyForShutdown?.(args[0]);
      globalThis.__aizomeSignalBridge?.onReadyForShutdown?.(args[0]);
    }
    const evt = { sender: dummySender, returnValue: undefined as unknown };
    ipcMainEmitter.emit(channel, evt, ...args);
  },

  sendSync(channel: string, ...args: unknown[]): unknown {
    const evt = { sender: dummySender, returnValue: undefined as unknown };
    if (ipcMainEmitter.listenerCount(channel) > 0) {
      ipcMainEmitter.emit(channel, evt, ...args);
      if (evt.returnValue !== undefined) {
        return evt.returnValue;
      }
    }
    const builtin = handleBuiltinSync(channel);
    if (builtin.handled) {
      return builtin.value;
    }
    return undefined;
  },

  on(channel: string, listener: (...args: unknown[]) => void) {
    ipcRendererEmitter.on(channel, listener);
    return this;
  },

  once(channel: string, listener: (...args: unknown[]) => void) {
    ipcRendererEmitter.once(channel, listener);
    return this;
  },

  off(channel: string, listener: (...args: unknown[]) => void) {
    ipcRendererEmitter.off(channel, listener);
    return this;
  },

  removeListener(channel: string, listener: (...args: unknown[]) => void) {
    ipcRendererEmitter.removeListener(channel, listener);
    return this;
  },

  removeAllListeners(channel?: string) {
    ipcRendererEmitter.removeAllListeners(channel);
    return this;
  },
};

export const app = {
  isPackaged: true,
  getName: () => 'Signal',
  getVersion: () => bus.shimConfig.version,
  getAppPath: () => bus.shimConfig.appRootDir,
  getPath(name: string): string {
    switch (name) {
      case 'userData':
        return bus.shimConfig.profileDir;
      case 'home':
        return os.homedir();
      case 'temp':
        return path.join(bus.shimConfig.profileDir, 'temp');
      case 'logs':
        return path.join(bus.shimConfig.profileDir, 'logs');
      case 'crashDumps':
        return path.join(bus.shimConfig.profileDir, 'Crashpad');
      case 'appData':
        return path.dirname(bus.shimConfig.profileDir);
      default:
        return bus.shimConfig.profileDir;
    }
  },
  setPath(_name: string, _value: string) {},
  getLocale: () => 'en-US',
  getPreferredSystemLanguages: () => ['en-US', 'en'],
  on() {
    return app;
  },
  once() {
    return app;
  },
  quit() {},
  exit(code = 0) {
    process.exit(code);
  },
  relaunch() {},
  requestSingleInstanceLock: () => true,
  whenReady: () => Promise.resolve(),
};

export const contextBridge = {
  exposeInMainWorld(key: string, value: unknown) {
    (globalThis as Record<string, unknown>)[key] = value;
  },
};

export const nativeTheme = {
  shouldUseDarkColors: true,
  themeSource: 'system',
  on() {},
  off() {},
};

export const nativeImage = {
  createEmpty: () => ({ isEmpty: () => true, toDataURL: () => '' }),
  createFromBuffer: () => ({ isEmpty: () => false, toDataURL: () => '' }),
  createFromPath: () => ({ isEmpty: () => true, toDataURL: () => '' }),
};

export const clipboard = {
  readText: () => '',
  writeText: () => {},
  clear: () => {},
};

export const shell = {
  openExternal: async () => {},
  openPath: async () => '',
  showItemInFolder: () => {},
};

export const dialog = {
  showOpenDialog: async () => ({ canceled: true, filePaths: [] }),
  showSaveDialog: async () => ({ canceled: true, filePath: undefined }),
  showMessageBox: async () => ({ response: 0 }),
  showErrorBox: () => {},
};

export const screen = {
  getPrimaryDisplay: () => ({
    bounds: { x: 0, y: 0, width: 1920, height: 1080 },
    workArea: { x: 0, y: 0, width: 1920, height: 1040 },
    scaleFactor: 1,
  }),
  getAllDisplays: () => [],
};

export const session = {
  defaultSession: {
    clearCache: async () => {},
    setPermissionRequestHandler: () => {},
    setPermissionCheckHandler: () => {},
  },
};

export const protocol = {
  handle: () => {},
  registerSchemesAsPrivileged: () => {},
};

export const net = {
  resolveHost: async (hostname: string) => {
    const res = await dns.lookup(hostname, { all: true });
    return {
      endpoints: res.map(r => ({
        address: r.address,
        family: r.family === 6 ? 'ipv6' : 'ipv4',
      })),
    };
  },
};

export const powerMonitor = new EventEmitter();
export const powerSaveBlocker = {
  start: () => 0,
  stop: () => {},
  isStarted: () => false,
};

export const safeStorage = {
  isEncryptionAvailable: () => false,
  getSelectedStorageBackend: () => 'basic_text',
  encryptString: (s: string) => Buffer.from(s, 'utf8'),
  decryptString: (b: Buffer) => b.toString('utf8'),
};

export const systemPreferences = {
  getMediaAccessStatus: () => 'not-determined',
  askForMediaAccess: async () => false,
  canPromptTouchID: () => false,
};

export const desktopCapturer = {
  getSources: async () => [],
};

export const Menu = {
  buildFromTemplate: () => ({}),
  setApplicationMenu: () => {},
};

export class BrowserWindow extends EventEmitter {
  static getAllWindows() {
    return [];
  }
  static getFocusedWindow() {
    return null;
  }
}

export class Notification extends EventEmitter {
  static isSupported() {
    return false;
  }
  show() {}
  close() {}
}

export default {
  app,
  ipcMain,
  ipcRenderer,
  contextBridge,
  nativeTheme,
  nativeImage,
  clipboard,
  shell,
  dialog,
  screen,
  session,
  protocol,
  net,
  powerMonitor,
  powerSaveBlocker,
  safeStorage,
  systemPreferences,
  desktopCapturer,
  Menu,
  BrowserWindow,
  Notification,
};
