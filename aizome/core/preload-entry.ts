// Copyright 2026 Aizome / Sekka contributors
// SPDX-License-Identifier: AGPL-3.0-only
//
// Loaded dynamically by bridge.ts AFTER MainSQL is unlocked and Electron shims
// are configured. Mirrors Signal-Desktop's own ts/windows/main/preload.preload.ts
// by requiring start.preload.ts first (preserving exact circular-init order)
// before exposing typed bindings to Signal's internal actions/services.

/* eslint-disable @typescript-eslint/no-require-imports */
require('../../ts/windows/main/start.preload.ts');

const { DataReader, DataWriter } = require('../../ts/sql/Client.preload.ts');
const {
  enqueueReactionForSend,
} = require('../../ts/reactions/enqueueReactionForSend.preload.ts');
const {
  sendEditedMessage,
} = require('../../ts/util/sendEditedMessage.preload.ts');
const { getSocketStatus } = require('../../ts/textsecure/WebAPI.preload.ts');
const { itemStorage } = require('../../ts/textsecure/Storage.preload.ts');
const {
  getMessageById,
} = require('../../ts/messages/getMessageById.preload.ts');

export const coreApi = {
  DataReader,
  DataWriter,
  enqueueReactionForSend,
  sendEditedMessage,
  getSocketStatus,
  itemStorage,
  getMessageById,
};

export default coreApi;
