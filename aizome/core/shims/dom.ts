// Copyright 2026 Aizome / Sekka contributors
// SPDX-License-Identifier: AGPL-3.0-only
//
// Minimal DOM/Browser globals shim so Signal-Desktop's official core
// (ConversationController, MessageReceiver, SendMessage, StorageService,
// ProfileService, SocketManager, Redux state, libsignal) runs cleanly in
// pure Node.js without Electron, Chromium, or React DOM.

import { EventEmitter } from 'node:events';
import * as os from 'node:os';

export type AizomeNotificationPayload = {
  title: string;
  body?: string;
  tag?: string;
  silent?: boolean;
};

export interface AizomeBridgeHooks {
  onCoreMounted?: () => void;
  onNotification?: (payload: AizomeNotificationPayload) => void;
  onBadgeCount?: (count: number) => void;
  onReadyForShutdown?: (error?: unknown) => void;
  onSocketActivity?: () => void;
}

declare global {
  // eslint-disable-next-line no-var
  var __aizomeSignalBridge: AizomeBridgeHooks | undefined;
}

class ShimClassList {
  #set = new Set<string>();
  add(...tokens: string[]) {
    for (const t of tokens) this.#set.add(t);
  }
  remove(...tokens: string[]) {
    for (const t of tokens) this.#set.delete(t);
  }
  contains(token: string) {
    return this.#set.has(token);
  }
  toggle(token: string, force?: boolean) {
    if (force === undefined) {
      if (this.#set.has(token)) {
        this.#set.delete(token);
        return false;
      }
      this.#set.add(token);
      return true;
    }
    if (force) this.#set.add(token);
    else this.#set.delete(token);
    return force;
  }
}

class ShimStyle {
  #props = new Map<string, string>();
  setProperty(name: string, value: string) {
    this.#props.set(name, value);
  }
  getPropertyValue(name: string) {
    return this.#props.get(name) ?? '';
  }
  removeProperty(name: string) {
    const prev = this.#props.get(name) ?? '';
    this.#props.delete(name);
    return prev;
  }
}

class ShimElement extends EventTarget {
  tagName: string;
  id = '';
  className = '';
  textContent = '';
  innerHTML = '';
  classList = new ShimClassList();
  style = new ShimStyle();
  children: ShimElement[] = [];
  childNodes: ShimElement[] = [];
  dataset: Record<string, string> = {};
  #attrs = new Map<string, string>();

  constructor(tagName = 'DIV') {
    super();
    this.tagName = tagName.toUpperCase();
  }

  setAttribute(name: string, value: string) {
    this.#attrs.set(name, String(value));
  }
  getAttribute(name: string) {
    return this.#attrs.get(name) ?? null;
  }
  removeAttribute(name: string) {
    this.#attrs.delete(name);
  }
  hasAttribute(name: string) {
    return this.#attrs.has(name);
  }
  appendChild<T extends ShimElement>(child: T): T {
    this.children.push(child);
    this.childNodes.push(child);
    return child;
  }
  removeChild<T extends ShimElement>(child: T): T {
    this.children = this.children.filter(c => c !== child);
    this.childNodes = this.childNodes.filter(c => c !== child);
    return child;
  }
  remove() {}
  focus() {}
  blur() {}
  play() {
    return Promise.resolve();
  }
  pause() {}
  load() {}
  closest(_sel: string) {
    return null;
  }
  querySelector(_sel: string) {
    return null;
  }
  querySelectorAll(_sel: string) {
    return [];
  }
  getBoundingClientRect() {
    return {
      x: 0,
      y: 0,
      top: 0,
      left: 0,
      right: 0,
      bottom: 0,
      width: 0,
      height: 0,
      toJSON() {
        return {};
      },
    };
  }
  getContext(_kind: string) {
    return null;
  }
}

class ShimStorage {
  #map = new Map<string, string>();
  get length() {
    return this.#map.size;
  }
  clear() {
    this.#map.clear();
  }
  getItem(key: string) {
    return this.#map.get(String(key)) ?? null;
  }
  key(index: number) {
    return Array.from(this.#map.keys())[index] ?? null;
  }
  removeItem(key: string) {
    this.#map.delete(String(key));
  }
  setItem(key: string, value: string) {
    this.#map.set(String(key), String(value));
  }
}

class ShimNotification extends EventTarget {
  static permission = 'granted';
  static requestPermission() {
    return Promise.resolve('granted');
  }
  title: string;
  body?: string;
  tag?: string;
  silent?: boolean;
  onclick: ((ev: Event) => void) | null = null;
  onclose: ((ev: Event) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onshow: ((ev: Event) => void) | null = null;

  constructor(
    title: string,
    options?: { body?: string; tag?: string; silent?: boolean }
  ) {
    super();
    this.title = title;
    this.body = options?.body;
    this.tag = options?.tag;
    this.silent = options?.silent;
    globalThis.__aizomeSignalBridge?.onNotification?.({
      title,
      body: options?.body,
      tag: options?.tag,
      silent: options?.silent,
    });
  }

  close() {}
}

class ShimAudio extends ShimElement {
  src = '';
  volume = 1;
  currentTime = 0;
  paused = true;
  constructor(src?: string) {
    super('AUDIO');
    if (src) this.src = src;
  }
}

class ShimDocument extends EventTarget {
  title = 'Aizu — Signal';
  visibilityState = 'visible';
  hidden = false;
  readyState = 'complete';
  documentElement = new ShimElement('HTML');
  head = new ShimElement('HEAD');
  body = new ShimElement('BODY');
  activeElement: ShimElement | null = null;
  #elementsById = new Map<string, ShimElement>();

  constructor() {
    super();
    const appContainer = new ShimElement('DIV');
    appContainer.id = 'app-container';
    this.#elementsById.set('app-container', appContainer);
    this.body.appendChild(appContainer);
    this.activeElement = this.body;
  }

  getElementById(id: string) {
    return this.#elementsById.get(id) ?? null;
  }
  createElement(tag: string) {
    return new ShimElement(tag);
  }
  createElementNS(_ns: string, tag: string) {
    return new ShimElement(tag);
  }
  createTextNode(text: string) {
    const el = new ShimElement('#text');
    el.textContent = text;
    return el;
  }
  createDocumentFragment() {
    return new ShimElement('#fragment');
  }
  querySelector(sel: string) {
    if (sel === '#app-container') return this.getElementById('app-container');
    return null;
  }
  querySelectorAll(_sel: string) {
    return [];
  }
  hasFocus() {
    return true;
  }
}

let installed = false;

export function installDomShims(): void {
  if (installed) return;
  installed = true;

  const g = globalThis as Record<string, unknown>;
  const windowEvents = new EventEmitter();
  windowEvents.setMaxListeners(100);

  const doc = new ShimDocument();
  const localStorage = new ShimStorage();
  const sessionStorage = new ShimStorage();

  // Attach EventTarget-style window listeners cleanly onto globalThis
  const winTarget = new EventTarget();
  g.window = globalThis;
  g.self = globalThis;
  g.document = doc;
  g.localStorage = localStorage;
  g.sessionStorage = sessionStorage;
  g.Notification = ShimNotification;
  g.Audio = ShimAudio;
  g.HTMLElement = ShimElement;
  g.Element = ShimElement;
  g.Node = ShimElement;
  g.HTMLImageElement = ShimElement;
  g.HTMLVideoElement = ShimElement;
  g.HTMLCanvasElement = ShimElement;

  if (typeof g.addEventListener !== 'function') {
    g.addEventListener = winTarget.addEventListener.bind(winTarget);
    g.removeEventListener = winTarget.removeEventListener.bind(winTarget);
    g.dispatchEvent = winTarget.dispatchEvent.bind(winTarget);
  }

  g.location = {
    href: 'https://signal.local/',
    origin: 'https://signal.local',
    protocol: 'https:',
    host: 'signal.local',
    hostname: 'signal.local',
    pathname: '/',
    search: '',
    hash: '',
    reload() {},
  };

  g.history = {
    length: 1,
    state: null,
    pushState() {},
    replaceState() {},
    back() {},
    forward() {},
  };

  g.screen = {
    width: 1920,
    height: 1080,
    availWidth: 1920,
    availHeight: 1040,
    colorDepth: 24,
    pixelDepth: 24,
  };

  g.devicePixelRatio = 1;
  g.innerWidth = 1280;
  g.innerHeight = 800;

  if (!g.navigator || typeof g.navigator !== 'object') {
    g.navigator = {};
  }
  const nav = g.navigator as Record<string, unknown>;
  try {
    Object.defineProperty(nav, 'onLine', {
      value: true,
      writable: true,
      configurable: true,
    });
  } catch {
    // Node 24 defines navigator on globalThis as getter-only; wrap if needed
    Object.defineProperty(g, 'navigator', {
      value: {
        userAgent: `AizuSignal/1.0 (${os.platform()} ${os.release()})`,
        language: 'en-US',
        languages: ['en-US', 'en'],
        platform: 'Linux x86_64',
        onLine: true,
        hardwareConcurrency: os.cpus().length,
        mediaDevices: {
          enumerateDevices: async () => [],
          addEventListener() {},
          removeEventListener() {},
        },
        clipboard: {
          writeText: async () => {},
          readText: async () => '',
        },
      },
      writable: true,
      configurable: true,
    });
  }

  g.matchMedia = (query: string) => ({
    matches: query.includes('dark'),
    media: query,
    onchange: null,
    addListener() {},
    removeListener() {},
    addEventListener() {},
    removeEventListener() {},
    dispatchEvent: () => false,
  });

  g.getSelection = () => ({
    toString: () => '',
    removeAllRanges() {},
  });

  g.requestAnimationFrame = (cb: (ts: number) => void) =>
    setTimeout(() => cb(performance.now()), 16);
  g.cancelAnimationFrame = (id: ReturnType<typeof setTimeout>) =>
    clearTimeout(id);
  g.requestIdleCallback = (
    cb: (deadline: { didTimeout: boolean; timeRemaining: () => number }) => void
  ) => setTimeout(() => cb({ didTimeout: false, timeRemaining: () => 50 }), 1);
  g.cancelIdleCallback = (id: ReturnType<typeof setTimeout>) =>
    clearTimeout(id);

  // Stub observers
  class NoopObserver {
    observe() {}
    unobserve() {}
    disconnect() {}
    takeRecords() {
      return [];
    }
  }
  g.MutationObserver = NoopObserver;
  g.ResizeObserver = NoopObserver;
  g.IntersectionObserver = NoopObserver;

  // Stub indexedDB so Signal-Desktop's legacy IndexedDB check returns "does not exist"
  g.indexedDB = {
    databases: async () => [],
    open: () => {
      const req: Record<string, unknown> = {
        result: {
          objectStoreNames: { length: 0, contains: () => false },
          close() {},
        },
      };
      setImmediate(() => {
        if (typeof req.onsuccess === 'function') {
          (req.onsuccess as (e: unknown) => void)({ target: req });
        }
      });
      return req;
    },
    deleteDatabase: () => {
      const req: Record<string, unknown> = {};
      setImmediate(() => {
        if (typeof req.onsuccess === 'function') {
          (req.onsuccess as (e: unknown) => void)({ target: req });
        }
      });
      return req;
    },
  };

  if (typeof g.Image === 'undefined') {
    g.Image = class ShimImage extends ShimElement {
      src = '';
      width = 0;
      height = 0;
      naturalWidth = 0;
      naturalHeight = 0;
      onload: (() => void) | null = null;
      onerror: ((err: unknown) => void) | null = null;
      constructor() {
        super('IMG');
      }
    };
  }
}
