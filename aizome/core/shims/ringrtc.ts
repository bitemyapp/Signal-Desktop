// Copyright 2026 Aizome / Sekka contributors
// SPDX-License-Identifier: AGPL-3.0-only
//
// Complete headless stub for @signalapp/ringrtc so Signal-Desktop's core
// runs cleanly in pure Node.js without WebRTC native audio/video hooks.

const noop = () => undefined;

class StubClass {
  close() {}
}

export const AnswerMessage = StubClass;
export const BusyMessage = StubClass;
export const Call = StubClass;
export const CallingMessage = StubClass;
export const CallLinkRootKey = StubClass;
export const CallLinkRestrictions = StubClass;
export const CallLinkState = {};
export const CallSummary = StubClass;
export const QualityStats = StubClass;
export const GroupCall = StubClass;
export const GroupMemberInfo = StubClass;
export const HangupMessage = StubClass;
export const IceCandidateMessage = StubClass;
export const OfferMessage = StubClass;
export const OpaqueMessage = StubClass;
export const VideoRequest = StubClass;
export const LocalDeviceState = StubClass;
export const RemoteDeviceState = StubClass;

export const CallMessageUrgency = {
  HandleImmediately: 0,
  Droppable: 1,
};
export const CallLogLevel = {
  Off: 0,
  Error: 1,
  Warn: 2,
  Info: 3,
  Debug: 4,
  Trace: 5,
};
export const CallState = {
  Prering: 'prering',
  Ringing: 'ringing',
  Accepted: 'accepted',
  Reconnecting: 'reconnecting',
  Ended: 'ended',
};
export const CallEndReason = {
  LocalHangup: 'LocalHangup',
  RemoteHangup: 'RemoteHangup',
  Declined: 'Declined',
  Busy: 'Busy',
  Timeout: 'Timeout',
};
export const CallRejectReason = {};
export const ConnectionState = {};
export const DataMode = { Normal: 0, Low: 1 };
export const JoinState = { NotJoined: 0, Joining: 1, Joined: 2 };
export const HttpMethod = { Get: 0, Put: 1, Post: 2, Delete: 3 };
export const HangupType = { Normal: 0, Accepted: 1, Declined: 2, Busy: 3, NeedPermission: 4 };
export const OfferType = { AudioCall: 0, VideoCall: 1 };
export const RingCancelReason = {};
export const RingUpdate = {};
export const GroupCallKind = {};
export const SpeechEvent = {};
export const PeekStatusCodes = {};
export const VideoPixelFormatEnum = {};
export const videoPixelFormatToEnum = () => 0;
export const callIdFromEra = () => BigInt(0);
export const callIdFromRingId = () => BigInt(0);
export const cleanAudioDeviceForLogging = (d: unknown) => d;
export const cleanAudioDeviceListForLogging = (d: unknown) => d;
export const truncateForLogging = (s: string) => s;

export class RingRTCType {
  call: unknown = null;
  handleCallingMessage = noop;
  handleCallMessage = noop;
  handleOutgoingSignaling = noop;
  handleIncomingCall = noop;
  handleStartCall = noop;
  handleOutputDeviceChanged = noop;
  handleInputDeviceChanged = noop;
  handleSettleStartPlayback = noop;
  handleSettleStartRecording = noop;
  handleRejectedIncomingCallRequest = noop;
  handleLogMessage = noop;
  handleSendHttpRequest = noop;
  handleSendCallMessage = noop;
  handleSendCallMessageToGroup = noop;
  handleGroupCallRingUpdate = noop;
  handleReceivedHttpResponse = noop;
  handleReceivedHttpResponseError = noop;
  handleSendSignalingSuccess = noop;
  handleSendSignalingFailure = noop;
  getAudioInputs = () => [];
  getAudioOutputs = () => [];
  getAudioDevices = () => [];
  getVideoDevices = () => [];
  setConfig = noop;
  setSelfUuid = noop;
  setLogLevel = noop;
  setAudioDevice = noop;
  setVideoDevice = noop;
  setPreferredDevice = noop;
  setMicrophoneWarmupEnabled = async () => undefined;
  start = noop;
  close = noop;
  createCall = () => null;
  startOutgoingCall = () => null;
  getCall = () => null;
  getGroupCall = () => null;
  createGroupCall = () => null;
  peekGroupCall = async () => null;
  getAllCalls = () => [];
  deleteAllCalls = noop;
  createCallLink = async () => null;
  deleteCallLink = async () => null;
  updateCallLinkName = async () => null;
  updateCallLinkRestrictions = async () => null;
  readCallLink = async () => null;
}

export const RingRTC = new RingRTCType();
export const CallManager = StubClass;

export default {
  RingRTC,
  RingRTCType,
  CallManager,
};
