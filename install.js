'use strict';
/*
 * Control Launcher — WebUSB ADB installer.
 *
 * A from-scratch ADB client in vanilla JS. No ADB library is loaded.
 * Everything runs locally in this browser tab: the APK is fetched from
 * this same site, verified by SHA-256, and pushed to the phone over USB.
 * No device data is sent anywhere.
 *
 * Protocol notes (AOSP adb, daemon side = adbd on the phone):
 *  - 24-byte little-endian header: command, arg0, arg1, data_length,
 *    data_checksum (plain byte SUM, not CRC32 despite the field's old
 *    name), magic = command ^ 0xffffffff.
 *  - CNXN handshake, AUTH token / signature / public-key fallback,
 *    OPEN / OKAY / WRTE / CLSE streams with OKAY flow control
 *    (never send a second WRTE on a stream before its OKAY).
 *  - File push uses the "sync:" service: SEND / DATA / DONE, then an
 *    OKAY or FAIL reply.
 *
 * AUTH signing subtlety: adbd verifies the signature with
 * RSA_verify(NID_sha1, token, 20, ...), i.e. the 20-byte token IS the
 * SHA-1 digest inside the PKCS#1 v1.5 DigestInfo. WebCrypto's
 * subtle.sign() with RSASSA-PKCS1-v1_5 + SHA-1 would hash the token
 * again first, producing DigestInfo(SHA1(token)), which adbd rejects
 * (the classic webadb.js bug — it then falls back to the public-key
 * prompt on every connect). So the key pair is generated with WebCrypto
 * (RSASSA-PKCS1-v1_5, SHA-1, 2048-bit, e=65537), exported as JWK, and
 * the signature is computed exactly as adbd expects: PKCS#1 v1.5
 * padding around DigestInfo(SHA-1, token), then m^d mod n with BigInt.
 * The JWK is persisted in IndexedDB so the phone only asks once.
 * Trade-off: an extractable JWK in IndexedDB is readable by any script
 * on this origin; it is only an ADB host key for phones you plug in,
 * and the page offers a "forget key" button.
 */

var ADB_CMD = {
  CNXN: 0x4e584e43, // "CNXN"
  AUTH: 0x48545541, // "AUTH"
  OPEN: 0x4e45504f, // "OPEN"
  OKAY: 0x59414b4f, // "OKAY"
  WRTE: 0x45545257, // "WRTE"
  CLSE: 0x45534c43  // "CLSE"
};
var AUTH_TOKEN = 1;
var AUTH_SIGNATURE = 2;
var AUTH_RSAPUBLICKEY = 3;
var ADB_VERSION = 0x01000001;
var HOST_MAX_PAYLOAD = 262144; // what we advertise in CNXN arg1
var SYNC_DATA_MAX = 65536;     // sync protocol DATA chunk ceiling
var PACKAGE_NAME = 'app.control.launcher';
var ADMIN_COMPONENT = 'app.control.launcher/app.control.launcher.AdminReceiver';
var REMOTE_APK_PATH = '/data/local/tmp/control-launcher.apk';
var KEY_COMMENT = 'control-web@browser';

/* ---------------- pure helpers (also unit-tested under Node) ---------------- */

function adbChecksum(bytes) {
  var sum = 0;
  for (var i = 0; i < bytes.length; i++) sum = (sum + bytes[i]) >>> 0;
  return sum >>> 0;
}

function encodePacket(command, arg0, arg1, payload) {
  payload = payload || new Uint8Array(0);
  var out = new Uint8Array(24 + payload.length);
  var view = new DataView(out.buffer);
  view.setUint32(0, command >>> 0, true);
  view.setUint32(4, arg0 >>> 0, true);
  view.setUint32(8, arg1 >>> 0, true);
  view.setUint32(12, payload.length >>> 0, true);
  view.setUint32(16, adbChecksum(payload), true);
  view.setUint32(20, (command ^ 0xffffffff) >>> 0, true);
  out.set(payload, 24);
  return out;
}

function decodeHeader(bytes) {
  // bytes: Uint8Array of at least 24
  var view = new DataView(bytes.buffer, bytes.byteOffset, 24);
  var command = view.getUint32(0, true);
  return {
    command: command,
    arg0: view.getUint32(4, true),
    arg1: view.getUint32(8, true),
    length: view.getUint32(12, true),
    checksum: view.getUint32(16, true),
    magic: view.getUint32(20, true),
    magicOk: view.getUint32(20, true) === ((command ^ 0xffffffff) >>> 0)
  };
}

function commandName(command) {
  for (var name in ADB_CMD) if (ADB_CMD[name] === command) return name;
  return '0x' + (command >>> 0).toString(16);
}

function base64Encode(bytes) {
  var bin = '';
  for (var i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

function base64UrlDecode(text) {
  var b64 = text.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4) b64 += '=';
  var bin = atob(b64);
  var out = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/* BigInt helpers for RSA math (modulus is 2048-bit). */

function bytesToBigInt(bytes) {
  var n = 0n;
  for (var i = 0; i < bytes.length; i++) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}

function bigIntToBytesBE(value, length) {
  var out = new Uint8Array(length);
  var v = value;
  for (var i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if (v !== 0n) throw new Error('integer does not fit in ' + length + ' bytes');
  return out;
}

function bigIntToBytesLE(value, length) {
  var be = bigIntToBytesBE(value, length);
  var out = new Uint8Array(length);
  for (var i = 0; i < length; i++) out[i] = be[length - 1 - i];
  return out;
}

function modPow(base, exponent, modulus) {
  var result = 1n;
  var b = base % modulus;
  var e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus;
    e >>= 1n;
    if (e > 0n) b = (b * b) % modulus;
  }
  return result;
}

function modInv(a, modulus) {
  // Extended Euclidean algorithm; a and modulus must be coprime.
  var oldR = a % modulus, r = modulus;
  var oldS = 1n, s = 0n;
  while (r !== 0n) {
    var q = oldR / r;
    var nextR = oldR - q * r; oldR = r; r = nextR;
    var nextS = oldS - q * s; oldS = s; s = nextS;
  }
  if (oldR !== 1n) throw new Error('not invertible');
  return ((oldS % modulus) + modulus) % modulus;
}

/*
 * Android's custom RSA public key struct (libcrypto_utils/android_pubkey.c),
 * 524 bytes, all little-endian:
 *   uint32 modulus_size_words  (64 for 2048-bit)
 *   uint32 n0inv               (-1 / n[0] mod 2^32)
 *   uint8  modulus[256]        (little-endian)
 *   uint8  rr[256]             (R^2 mod n, R = 2^2048, little-endian)
 *   uint32 exponent
 * Wire form: base64(struct) + " " + comment + "\0".
 */
function encodeAdbPublicKeyStruct(jwk) {
  var n = bytesToBigInt(base64UrlDecode(jwk.n));
  var e = bytesToBigInt(base64UrlDecode(jwk.e));
  if (n <= 0n || (n & 1n) === 0n) throw new Error('bad RSA modulus');
  var words = 64;
  var size = 256;
  var r32 = 1n << 32n;
  var n0inv = (r32 - modInv(n % r32, r32)) % r32;
  var rr = modPow(1n << 2048n, 2n, n); // (2^2048)^2 mod n = 2^4096 mod n
  var out = new Uint8Array(4 + 4 + size + size + 4);
  var view = new DataView(out.buffer);
  view.setUint32(0, words, true);
  view.setUint32(4, Number(n0inv), true);
  out.set(bigIntToBytesLE(n, size), 8);
  out.set(bigIntToBytesLE(rr, size), 8 + size);
  view.setUint32(8 + size + size, Number(e), true);
  return out;
}

function encodeAdbPublicKeyPayload(jwk, comment) {
  var text = base64Encode(encodeAdbPublicKeyStruct(jwk)) + ' ' + (comment || KEY_COMMENT) + '\0';
  return new TextEncoder().encode(text);
}

/*
 * Sign an AUTH token the way adbd verifies it: PKCS#1 v1.5 padding
 * around DigestInfo(SHA-1) with the token itself as the digest,
 * then raw RSA private exponentiation. Returns 256 bytes.
 */
var SHA1_DIGEST_INFO_PREFIX = new Uint8Array([
  0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e,
  0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x10
]);

function signAuthToken(jwk, token) {
  if (!jwk.d) throw new Error('private key component missing');
  var n = bytesToBigInt(base64UrlDecode(jwk.n));
  var d = bytesToBigInt(base64UrlDecode(jwk.d));
  var size = 256;
  var t = new Uint8Array(SHA1_DIGEST_INFO_PREFIX.length + token.length);
  t.set(SHA1_DIGEST_INFO_PREFIX, 0);
  t.set(token, SHA1_DIGEST_INFO_PREFIX.length);
  if (t.length > size - 11) throw new Error('token too long to sign');
  var em = new Uint8Array(size);
  em[0] = 0x00;
  em[1] = 0x01;
  var psLen = size - t.length - 3;
  for (var i = 0; i < psLen; i++) em[2 + i] = 0xff;
  em[2 + psLen] = 0x00;
  em.set(t, 3 + psLen);
  var sig = modPow(bytesToBigInt(em), d, n);
  return bigIntToBytesBE(sig, size);
}

/* sync: protocol sub-packet: 4-char id + uint32 LE length + payload. */
function encodeSyncPacket(id, payload) {
  payload = payload || new Uint8Array(0);
  var out = new Uint8Array(8 + payload.length);
  for (var i = 0; i < 4; i++) out[i] = id.charCodeAt(i);
  new DataView(out.buffer).setUint32(4, payload.length, true);
  out.set(payload, 8);
  return out;
}

function encodeSyncDone(mtimeSeconds) {
  var out = new Uint8Array(8);
  var id = 'DONE';
  for (var i = 0; i < 4; i++) out[i] = id.charCodeAt(i);
  new DataView(out.buffer).setUint32(4, mtimeSeconds >>> 0, true);
  return out;
}

function concatBytes(a, b) {
  var out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function hexEncode(bytes) {
  var s = '';
  for (var i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

/* ---------------- IndexedDB key persistence ---------------- */

var IDB_NAME = 'control-web-installer';
var IDB_STORE = 'keys';
var IDB_KEY_ID = 'adb-host-key-v1';

function idbOpen() {
  return new Promise(function (resolve, reject) {
    var req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = function () { req.result.createObjectStore(IDB_STORE); };
    req.onsuccess = function () { resolve(req.result); };
    req.onerror = function () { reject(req.error); };
  });
}

function idbGet(key) {
  return idbOpen().then(function (db) {
    return new Promise(function (resolve, reject) {
      var req = db.transaction(IDB_STORE, 'readonly').objectStore(IDB_STORE).get(key);
      req.onsuccess = function () { resolve(req.result || null); };
      req.onerror = function () { reject(req.error); };
    });
  });
}

function idbPut(key, value) {
  return idbOpen().then(function (db) {
    return new Promise(function (resolve, reject) {
      var tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put(value, key);
      tx.oncomplete = function () { resolve(); };
      tx.onerror = function () { reject(tx.error); };
    });
  });
}

function idbDelete(key) {
  return idbOpen().then(function (db) {
    return new Promise(function (resolve, reject) {
      var tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).delete(key);
      tx.oncomplete = function () { resolve(); };
      tx.onerror = function () { reject(tx.error); };
    });
  });
}

function isUsableJwk(jwk) {
  return !!(jwk && jwk.kty === 'RSA' && jwk.n && jwk.e && jwk.d &&
    base64UrlDecode(jwk.n).length >= 255);
}

/*
 * Load the saved ADB host key, or generate one with WebCrypto
 * (RSASSA-PKCS1-v1_5, SHA-1, 2048-bit) and persist its JWK.
 */
function loadOrCreateHostKey(log) {
  return idbGet(IDB_KEY_ID).catch(function () { return null; }).then(function (saved) {
    if (saved && isUsableJwk(saved.privateJwk)) {
      log('Using saved ADB host key from this browser (IndexedDB).');
      return saved.privateJwk;
    }
    log('Generating a new 2048-bit ADB host key with WebCrypto…');
    return crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
        hash: { name: 'SHA-1' }
      },
      true,
      ['sign', 'verify']
    ).then(function (pair) {
      return Promise.all([
        crypto.subtle.exportKey('jwk', pair.privateKey),
        crypto.subtle.exportKey('jwk', pair.publicKey)
      ]);
    }).then(function (jwks) {
      var record = { privateJwk: jwks[0], publicJwk: jwks[1], createdAt: new Date().toISOString() };
      return idbPut(IDB_KEY_ID, record).then(function () {
        log('ADB host key saved in IndexedDB for next time.');
        return record.privateJwk;
      });
    });
  });
}

/* ---------------- ADB stream ---------------- */

function AdbStream(conn, localId, service) {
  this.conn = conn;
  this.localId = localId;
  this.remoteId = 0;
  this.service = service;
  this.opened = false;
  this.closed = false;
  this.closeSent = false;
  this._chunks = [];        // buffered incoming payload bytes
  this._buffered = 0;
  this._dataWaiters = [];   // {resolve} woken on data/close
  this._okayWaiters = [];   // {resolve, reject} one per outstanding WRTE
  this._openResolve = null;
  this._openReject = null;
  this.onData = null;       // optional live callback (Uint8Array)
}

AdbStream.prototype._wakeDataWaiters = function () {
  var waiters = this._dataWaiters;
  this._dataWaiters = [];
  waiters.forEach(function (w) { w(); });
};

AdbStream.prototype._handleOkay = function (remoteId) {
  if (!this.opened) {
    this.opened = true;
    this.remoteId = remoteId;
    if (this._openResolve) this._openResolve(this);
    return;
  }
  var waiter = this._okayWaiters.shift();
  if (waiter) waiter.resolve();
  // A stray OKAY with no waiter is ignored; we never have more than
  // one WRTE outstanding, so this should not happen.
};

AdbStream.prototype._handleWrite = function (payload) {
  if (payload.length) {
    this._chunks.push(payload);
    this._buffered += payload.length;
    if (this.onData) {
      try { this.onData(payload); } catch (e) { /* UI only */ }
    }
  }
  // Flow control: acknowledge every WRTE so the device sends the next.
  var self = this;
  this.conn._sendPacket(ADB_CMD.OKAY, this.localId, this.remoteId, null)
    .catch(function (err) { self.conn._log('OKAY ack failed: ' + err.message, 'warn'); });
  this._wakeDataWaiters();
};

AdbStream.prototype._handleClose = function () {
  if (this.closed) return;
  this.closed = true;
  if (!this.opened && this._openReject) {
    this._openReject(new Error('device refused stream "' + this.service + '" (CLSE)'));
  }
  var waiters = this._okayWaiters;
  this._okayWaiters = [];
  waiters.forEach(function (w) {
    w.reject(new Error('stream "' + this.service + '" closed by device while writing'));
  }.bind(this));
  this._wakeDataWaiters();
  // Reply CLSE once, per protocol, unless we initiated the close.
  if (!this.closeSent && this.remoteId) {
    this.closeSent = true;
    this.conn._sendPacket(ADB_CMD.CLSE, this.localId, this.remoteId, null).catch(function () {});
  }
  this.conn._streams.delete(this.localId);
};

AdbStream.prototype.write = function (data) {
  var self = this;
  var maxPayload = this.conn.maxPayload;
  var offset = 0;
  function next() {
    if (offset >= data.length) return Promise.resolve();
    if (self.closed) return Promise.reject(new Error('stream "' + self.service + '" is closed'));
    var chunk = data.subarray(offset, Math.min(offset + maxPayload, data.length));
    offset += chunk.length;
    // Register the OKAY waiter BEFORE sending, then wait for it:
    // exactly one unacknowledged WRTE at a time.
    var ack = new Promise(function (resolve, reject) {
      self._okayWaiters.push({ resolve: resolve, reject: reject });
    });
    return self.conn._sendPacket(ADB_CMD.WRTE, self.localId, self.remoteId, chunk)
      .then(function () { return ack; })
      .then(next);
  }
  if (data.length === 0) {
    // A zero-length WRTE is legal but pointless here; still honour flow control.
    var ack0 = new Promise(function (resolve, reject) {
      self._okayWaiters.push({ resolve: resolve, reject: reject });
    });
    return this.conn._sendPacket(ADB_CMD.WRTE, this.localId, this.remoteId, new Uint8Array(0))
      .then(function () { return ack0; });
  }
  return next();
};

AdbStream.prototype._take = function (count) {
  var out = new Uint8Array(count);
  var written = 0;
  while (written < count && this._chunks.length) {
    var head = this._chunks[0];
    var take = Math.min(head.length, count - written);
    out.set(head.subarray(0, take), written);
    written += take;
    if (take === head.length) this._chunks.shift();
    else this._chunks[0] = head.subarray(take);
  }
  this._buffered -= written;
  return out.subarray(0, written);
};

AdbStream.prototype.readExact = function (count, timeoutMs) {
  var self = this;
  var deadline = Date.now() + (timeoutMs || 30000);
  function attempt() {
    if (self._buffered >= count) return Promise.resolve(self._take(count));
    if (self.closed) {
      return Promise.reject(new Error(
        'stream "' + self.service + '" closed with ' + self._buffered +
        ' of ' + count + ' expected bytes'));
    }
    var remaining = deadline - Date.now();
    if (remaining <= 0) {
      return Promise.reject(new Error('timed out reading from "' + self.service + '"'));
    }
    return new Promise(function (resolve) {
      var timer = setTimeout(resolve, remaining);
      self._dataWaiters.push(function () { clearTimeout(timer); resolve(); });
    }).then(attempt);
  }
  return attempt();
};

AdbStream.prototype.readToEnd = function (timeoutMs) {
  var self = this;
  var deadline = Date.now() + (timeoutMs || 30000);
  function attempt() {
    if (self.closed) {
      var all = self._take(self._buffered);
      return Promise.resolve(all);
    }
    var remaining = deadline - Date.now();
    if (remaining <= 0) {
      return Promise.reject(new Error(
        'timed out after ' + Math.round((timeoutMs || 30000) / 1000) +
        's waiting for "' + self.service + '" to finish'));
    }
    return new Promise(function (resolve) {
      var timer = setTimeout(resolve, remaining);
      self._dataWaiters.push(function () { clearTimeout(timer); resolve(); });
    }).then(attempt);
  }
  return attempt();
};

AdbStream.prototype.close = function () {
  if (this.closed || this.closeSent) return Promise.resolve();
  this.closeSent = true;
  this.closed = true;
  this.conn._streams.delete(this.localId);
  this._wakeDataWaiters();
  if (!this.remoteId) return Promise.resolve();
  return this.conn._sendPacket(ADB_CMD.CLSE, this.localId, this.remoteId, null)
    .catch(function () {});
};

/* ---------------- ADB connection over WebUSB ---------------- */

function AdbConnection(device, iface, endpointIn, endpointOut, log) {
  this.device = device;
  this.interfaceNumber = iface;
  this.endpointIn = endpointIn;
  this.endpointOut = endpointOut;
  this._log = log;
  this.maxPayload = 4096; // until CNXN negotiates better
  this.banner = '';
  this._streams = new Map();
  this._nextLocalId = 1;
  this._rxBuffer = new Uint8Array(0);
  this._handshakeWaiter = null; // {resolve, reject} during CNXN/AUTH
  this._readerRunning = false;
  this._closed = false;
  this._sendChain = Promise.resolve(); // serialize transferOut calls
  // Optional non-USB transport (wireless raw socket): {send(bytes),
  // readable, close()}. When set, device/iface/endpoints are unused.
  this._transport = null;
}

AdbConnection.prototype._sendPacket = function (command, arg0, arg1, payload) {
  var packet = encodePacket(command, arg0, arg1, payload || new Uint8Array(0));
  var self = this;
  var run = this._sendChain.then(function () {
    if (self._transport) return self._transport.send(packet);
    return self.device.transferOut(self.endpointOut, packet).then(function (result) {
      if (result.status !== 'ok') {
        throw new Error('USB transferOut status: ' + result.status);
      }
      if (result.bytesWritten !== packet.length) {
        throw new Error('USB short write: ' + result.bytesWritten + ' of ' + packet.length);
      }
    });
  });
  // Keep the chain alive after a failure; the caller still sees it.
  this._sendChain = run.catch(function () {});
  return run;
};

AdbConnection.prototype._dispatch = function (header, payload) {
  if (this._handshakeWaiter &&
      (header.command === ADB_CMD.CNXN || header.command === ADB_CMD.AUTH ||
       header.command === ADB_CMD.CLSE)) {
    var waiter = this._handshakeWaiter;
    this._handshakeWaiter = null;
    waiter.resolve({ header: header, payload: payload });
    return;
  }
  var stream = this._streams.get(header.arg1);
  if (!stream) {
    if (header.command === ADB_CMD.WRTE && header.arg0) {
      // Acknowledge data for a stream we already dropped, so the
      // device does not stall; then tell it to close.
      this._sendPacket(ADB_CMD.OKAY, header.arg1, header.arg0, null).catch(function () {});
      this._sendPacket(ADB_CMD.CLSE, header.arg1, header.arg0, null).catch(function () {});
    }
    return;
  }
  if (header.command === ADB_CMD.OKAY) stream._handleOkay(header.arg0);
  else if (header.command === ADB_CMD.WRTE) stream._handleWrite(payload);
  else if (header.command === ADB_CMD.CLSE) stream._handleClose();
  else this._log('Ignoring unexpected ' + commandName(header.command) + ' packet.', 'warn');
};

AdbConnection.prototype._failAll = function (err) {
  if (this._handshakeWaiter) {
    var waiter = this._handshakeWaiter;
    this._handshakeWaiter = null;
    waiter.reject(err);
  }
  var streams = Array.from(this._streams.values());
  streams.forEach(function (s) {
    if (!s.opened && s._openReject) s._openReject(err);
    s._handleClose();
  });
};

AdbConnection.prototype._ingest = function (data) {
  if (data.length) this._rxBuffer = concatBytes(this._rxBuffer, data.slice());
  while (this._rxBuffer.length >= 24) {
    var header = decodeHeader(this._rxBuffer);
    if (!header.magicOk) {
      throw new Error('ADB packet magic mismatch (command ' +
        commandName(header.command) + '); stream is desynchronized');
    }
    if (header.length > 16 * 1024 * 1024) {
      throw new Error('ADB packet length implausible: ' + header.length);
    }
    if (this._rxBuffer.length < 24 + header.length) break;
    var payload = this._rxBuffer.subarray(24, 24 + header.length).slice();
    this._rxBuffer = this._rxBuffer.slice(24 + header.length);
    if (adbChecksum(payload) !== header.checksum) {
      this._log('Warning: ADB checksum mismatch on ' +
        commandName(header.command) + ' packet.', 'warn');
    }
    this._dispatch(header, payload);
  }
};

AdbConnection.prototype._readerLoop = function () {
  var self = this;
  this._readerRunning = true;
  if (this._transport) {
    var reader = this._transport.readable.getReader();
    var pump = function () {
      if (self._closed) { self._readerRunning = false; return Promise.resolve(); }
      return reader.read().then(function (result) {
        if (result.done) throw new Error('wireless socket closed by phone');
        if (result.value && result.value.length) self._ingest(result.value);
        return pump();
      });
    };
    pump().catch(function (err) {
      self._readerRunning = false;
      if (!self._closed) {
        self._log('Wireless reader stopped: ' + err.message, 'error');
        self._failAll(err);
      }
    });
    return;
  }
  function step() {
    if (self._closed) { self._readerRunning = false; return Promise.resolve(); }
    return self.device.transferIn(self.endpointIn, 65536).then(function (result) {
      if (result.status === 'stall') {
        self._log('USB IN endpoint stalled; clearing halt.', 'warn');
        return self.device.clearHalt('in', self.endpointIn).then(step);
      }
      if (result.status !== 'ok') {
        throw new Error('USB transferIn status: ' + result.status);
      }
      var data = new Uint8Array(result.data.buffer, result.data.byteOffset, result.data.byteLength);
      // Bulk transfers do not guarantee ADB packet boundaries, so
      // this stream reassembly is required, not optional.
      self._ingest(data);
      return step();
    }).catch(function (err) {
      self._readerRunning = false;
      if (!self._closed) {
        self._log('USB reader stopped: ' + err.message, 'error');
        self._failAll(err);
      }
    });
  }
  return step();
};

AdbConnection.prototype._waitHandshakePacket = function (timeoutMs, what) {
  var self = this;
  return new Promise(function (resolve, reject) {
    var timer = setTimeout(function () {
      if (self._handshakeWaiter) {
        self._handshakeWaiter = null;
        reject(new Error('timed out waiting for ' + what));
      }
    }, timeoutMs);
    self._handshakeWaiter = {
      resolve: function (pkt) { clearTimeout(timer); resolve(pkt); },
      reject: function (err) { clearTimeout(timer); reject(err); }
    };
  });
};

/*
 * CNXN + AUTH handshake. onAuthPrompt() is called when the phone is
 * showing (or about to show) the RSA fingerprint prompt.
 */
AdbConnection.prototype.connect = function (hostKeyJwk, onAuthPrompt) {
  var self = this;
  this._readerLoop();
  var banner = new TextEncoder().encode('host::\0');
  this._log('Sending CNXN (ADB version 0x' + ADB_VERSION.toString(16) +
    ', max payload ' + HOST_MAX_PAYLOAD + ')…');
  var triedSignature = false;
  var sentPublicKey = false;

  function handlePacket(pkt) {
    var header = pkt.header;
    if (header.command === ADB_CMD.CNXN) {
      self.maxPayload = Math.max(1024, Math.min(header.arg1 || 4096, HOST_MAX_PAYLOAD));
      self.banner = new TextDecoder().decode(pkt.payload).replace(/\0.*$/, '');
      self._log('Connected. Device banner: ' + (self.banner || '(empty)'));
      self._log('Negotiated max payload: ' + self.maxPayload + ' bytes.');
      return Promise.resolve(self);
    }
    if (header.command === ADB_CMD.CLSE) {
      throw new Error('device closed the connection during handshake');
    }
    if (header.command !== ADB_CMD.AUTH || header.arg0 !== AUTH_TOKEN) {
      throw new Error('unexpected handshake packet: ' + commandName(header.command) +
        ' arg0=' + header.arg0);
    }
    var token = pkt.payload;
    if (!triedSignature) {
      triedSignature = true;
      self._log('Device sent AUTH token (' + token.length +
        ' bytes); signing with saved host key…');
      var signature = signAuthToken(hostKeyJwk, token);
      return self._sendPacket(ADB_CMD.AUTH, AUTH_SIGNATURE, 0, signature)
        .then(function () {
          return self._waitHandshakePacket(30000, 'CNXN after signature');
        })
        .then(handlePacket);
    }
    if (!sentPublicKey) {
      sentPublicKey = true;
      self._log('Signature not accepted (new key for this phone). ' +
        'Sending public key — watch the phone for the RSA prompt.');
      if (onAuthPrompt) onAuthPrompt();
      var payload = encodeAdbPublicKeyPayload(hostKeyJwk, KEY_COMMENT);
      return self._sendPacket(ADB_CMD.AUTH, AUTH_RSAPUBLICKEY, 0, payload)
        .then(function () {
          // The user has to tap "Allow" on the phone; give them time.
          return self._waitHandshakePacket(180000,
            'CNXN after public key (did you tap Allow on the phone?)');
        })
        .then(handlePacket);
    }
    throw new Error('device rejected both signature and public key. ' +
      'If you tapped Deny on the phone, disconnect, revoke USB debugging ' +
      'authorizations in Developer options if needed, and try again.');
  }

  return this._sendPacket(ADB_CMD.CNXN, ADB_VERSION, HOST_MAX_PAYLOAD, banner)
    .then(function () {
      return self._waitHandshakePacket(30000, 'CNXN/AUTH reply');
    })
    .then(handlePacket);
};

AdbConnection.prototype.openStream = function (service, timeoutMs) {
  var localId = this._nextLocalId++;
  var stream = new AdbStream(this, localId, service);
  this._streams.set(localId, stream);
  var self = this;
  var opened = new Promise(function (resolve, reject) {
    stream._openResolve = resolve;
    stream._openReject = reject;
    setTimeout(function () {
      if (!stream.opened && !stream.closed) {
        self._streams.delete(localId);
        reject(new Error('timed out opening "' + service + '"'));
      }
    }, timeoutMs || 20000);
  });
  var payload = new TextEncoder().encode(service + '\0');
  return this._sendPacket(ADB_CMD.OPEN, localId, 0, payload).then(function () {
    return opened;
  });
};

/* Run a shell command, return its combined output as text. */
AdbConnection.prototype.shell = function (command, timeoutMs) {
  var self = this;
  return this.openStream('shell:' + command).then(function (stream) {
    return stream.readToEnd(timeoutMs || 60000).then(function (bytes) {
      return new TextDecoder().decode(bytes);
    }).catch(function (err) {
      stream.close();
      throw err;
    });
  }).then(function (text) {
    return text;
  }, function (err) {
    self._log('shell failed (' + command + '): ' + err.message, 'error');
    throw err;
  });
};

/*
 * Push bytes to a path via the sync: service.
 * SEND "<path>,0644" then DATA chunks (<=64K) then DONE <mtime>,
 * then read the 8-byte OKAY/FAIL reply.
 */
AdbConnection.prototype.pushFile = function (bytes, remotePath, onProgress) {
  var self = this;
  return this.openStream('sync:').then(function (stream) {
    var sendArg = new TextEncoder().encode(remotePath + ',0644');
    var sent = 0;
    var chain = stream.write(encodeSyncPacket('SEND', sendArg));
    var offset = 0;
    function nextChunk() {
      if (offset >= bytes.length) return Promise.resolve();
      var chunk = bytes.subarray(offset, Math.min(offset + SYNC_DATA_MAX, bytes.length));
      offset += chunk.length;
      return stream.write(encodeSyncPacket('DATA', chunk)).then(function () {
        sent += chunk.length;
        if (onProgress) onProgress(sent, bytes.length);
        return nextChunk();
      });
    }
    return chain.then(nextChunk).then(function () {
      var mtime = Math.floor(Date.now() / 1000);
      return stream.write(encodeSyncDone(mtime));
    }).then(function () {
      return stream.readExact(8, 120000);
    }).then(function (reply) {
      var id = new TextDecoder().decode(reply.subarray(0, 4));
      var len = new DataView(reply.buffer, reply.byteOffset).getUint32(4, true);
      if (id === 'OKAY') {
        self._log('sync: OKAY — ' + bytes.length + ' bytes written to ' + remotePath + '.');
        return stream.close();
      }
      if (id === 'FAIL') {
        return stream.readExact(len, 30000).then(function (msg) {
          var text = new TextDecoder().decode(msg);
          return stream.close().then(function () {
            throw new Error('sync FAIL: ' + text);
          });
        });
      }
      return stream.close().then(function () {
        throw new Error('sync: unexpected reply "' + id + '"');
      });
    }).catch(function (err) {
      stream.close();
      throw err;
    });
  });
};

AdbConnection.prototype.disconnect = function () {
  var self = this;
  this._closed = true;
  var streams = Array.from(this._streams.values());
  return Promise.all(streams.map(function (s) { return s.close(); }))
    .then(function () {
      if (self._transport) return self._transport.close();
      return self.device.releaseInterface(self.interfaceNumber).catch(function () {});
    })
    .then(function () {
      return self.device.close().catch(function () {});
    });
};

/* Find the ADB interface (class 255, subclass 66, protocol 1). */
function findAdbInterface(device) {
  var configs = device.configurations || [];
  for (var c = 0; c < configs.length; c++) {
    var ifaces = configs[c].interfaces || [];
    for (var i = 0; i < ifaces.length; i++) {
      var alternates = ifaces[i].alternates || [];
      for (var a = 0; a < alternates.length; a++) {
        var alt = alternates[a];
        if (alt.interfaceClass === 255 && alt.interfaceSubclass === 66 &&
            alt.interfaceProtocol === 1) {
          var epIn = null, epOut = null;
          (alt.endpoints || []).forEach(function (ep) {
            if (ep.type !== 'bulk') return;
            if (ep.direction === 'in') epIn = ep.endpointNumber;
            if (ep.direction === 'out') epOut = ep.endpointNumber;
          });
          if (epIn !== null && epOut !== null) {
            return {
              configurationValue: configs[c].configurationValue,
              interfaceNumber: ifaces[i].interfaceNumber,
              alternateSetting: alt.alternateSetting,
              endpointIn: epIn,
              endpointOut: epOut
            };
          }
        }
      }
    }
  }
  return null;
}

function describeInterfaces(device) {
  var parts = [];
  (device.configurations || []).forEach(function (config) {
    (config.interfaces || []).forEach(function (iface) {
      (iface.alternates || []).forEach(function (alt) {
        parts.push('iface ' + iface.interfaceNumber + ' class ' + alt.interfaceClass +
          '/' + alt.interfaceSubclass + '/' + alt.interfaceProtocol);
      });
    });
  });
  return parts.join('; ') || '(none reported)';
}

/* Node test hook: pure functions only, no DOM touched. */
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    ADB_CMD: ADB_CMD,
    adbChecksum: adbChecksum,
    encodePacket: encodePacket,
    decodeHeader: decodeHeader,
    encodeAdbPublicKeyStruct: encodeAdbPublicKeyStruct,
    encodeAdbPublicKeyPayload: encodeAdbPublicKeyPayload,
    signAuthToken: signAuthToken,
    encodeSyncPacket: encodeSyncPacket,
    encodeSyncDone: encodeSyncDone,
    validateWirelessFields: validateWirelessFields,
    buildWirelessCommands: buildWirelessCommands,
    detectDeviceContext: detectDeviceContext,
    bytesToBigInt: bytesToBigInt,
    modPow: modPow,
    modInv: modInv,
    base64UrlDecode: base64UrlDecode
  };
}


/* ----- wireless ADB + same-device detection (pure, node-testable) ----- */

function validateWirelessFields(f) {
  var errors = [];
  var ip = String(f.ip || '').trim();
  var pairPort = String(f.pairPort || '').trim();
  var pairCode = String(f.pairCode || '').trim();
  var connectPort = String(f.connectPort || '').trim();
  var ipOk = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(ip) &&
    ip.split('.').every(function (o) { return Number(o) <= 255; });
  if (!ipOk) errors.push('Enter the phone IP address from the Wireless debugging screen (like 192.168.1.42).');
  function portOk(v) { return /^\d{1,5}$/.test(v) && Number(v) >= 1 && Number(v) <= 65535; }
  if (pairPort && !portOk(pairPort)) errors.push('Pairing port must be a number 1-65535.');
  if (pairCode && !/^\d{6}$/.test(pairCode)) errors.push('Pairing code is the 6 digits on the phone.');
  if (pairPort && !pairCode) errors.push('Pairing port given but no pairing code — add the 6-digit code, or clear the pairing port if already paired.');
  if (pairCode && !pairPort) errors.push('Pairing code given but no pairing port — both are on the phone pairing dialog.');
  if (connectPort && !portOk(connectPort)) errors.push('Connect port must be a number 1-65535.');
  if (!connectPort && !pairPort) errors.push('Enter at least the connect port (Wireless debugging screen), or pairing port + code.');
  return { ok: errors.length === 0, errors: errors,
    ip: ip, pairPort: pairPort, pairCode: pairCode, connectPort: connectPort };
}

function buildWirelessCommands(f, apkUrl) {
  var lines = [];
  if (f.pairPort) lines.push('adb pair ' + f.ip + ':' + f.pairPort + ' ' + f.pairCode);
  var target = f.ip + ':' + (f.connectPort || '<connect-port>');
  lines.push('adb connect ' + target);
  lines.push('curl -LO ' + apkUrl);
  lines.push('adb -s ' + target + ' install -r -d control-launcher.apk');
  lines.push('adb -s ' + target + ' shell cmd role add-role-holder android.app.role.HOME app.control.launcher');
  return lines.join('\n');
}

/*
 * Same-device detection: is this page running on the phone it would
 * install onto, another phone, or a desktop? Signals: UA-CH mobile/
 * platform when present, UA string, touch points. WebUSB presence is
 * reported separately — desktop Chrome/Edge has it, phone browsers
 * effectively never expose a usable ADB host road to themselves.
 */
function detectDeviceContext(nav, env) {
  nav = nav || {};
  env = env || {};
  var ua = String(nav.userAgent || '');
  var uaData = nav.userAgentData || null;
  var platform = env.platform || (uaData && uaData.platform) || nav.platform || '';
  var mobileHint = typeof env.mobile === 'boolean' ? env.mobile
    : (uaData && typeof uaData.mobile === 'boolean' ? uaData.mobile : null);
  var touch = nav.maxTouchPoints || 0;
  var coarse = !!env.coarsePointer;
  var smallScreen = typeof env.minScreenSide === 'number' && env.minScreenSide <= 820;
  var isAndroid = /Android/i.test(ua) || /Android/i.test(platform) ||
    /* Chrome "Desktop site" on Android reports a Linux desktop UA;
       touch + coarse pointer + phone-size screen gives it away. */
    (/Linux/i.test(platform) && touch > 0 && coarse && smallScreen && !/CrOS/i.test(ua));
  var isIOS = /iPhone|iPad|iPod/i.test(ua) ||
    (/Mac/i.test(platform) && touch > 1 && coarse);
  var isPhone = mobileHint === true || isAndroid || /iPhone|iPod/i.test(ua) ||
    /Mobile/i.test(ua) || (touch > 0 && coarse && smallScreen && !/CrOS/i.test(ua));
  var kind = isAndroid ? 'android-phone' : isIOS ? 'ios-device'
    : isPhone ? 'phone' : 'desktop';
  return {
    kind: kind,
    isAndroid: isAndroid,
    isIOS: isIOS,
    isPhone: isPhone,
    hasWebUsb: !!nav.usb,
    hasRawSockets: typeof TCPSocket !== 'undefined',
    platform: platform || '(unknown)'
  };
}

/* ---------------- page UI ---------------- */

if (typeof document !== 'undefined') {
  (function () {
    var $ = function (id) { return document.getElementById(id); };

    var state = {
      conn: null,
      device: null,
      apkBytes: null,
      apkMeta: null,
      busy: false
    };

    var PERMISSIONS = [
      'POST_NOTIFICATIONS',
      'READ_CONTACTS', 'WRITE_CONTACTS',
      'CALL_PHONE', 'READ_PHONE_STATE', 'READ_CALL_LOG', 'ANSWER_PHONE_CALLS',
      'SEND_SMS', 'READ_SMS', 'RECEIVE_SMS',
      'CAMERA', 'RECORD_AUDIO',
      'ACCESS_FINE_LOCATION', 'ACCESS_COARSE_LOCATION',
      'BLUETOOTH_CONNECT',
      'READ_MEDIA_IMAGES', 'READ_MEDIA_VIDEO', 'READ_MEDIA_AUDIO'
    ];

    function log(message, level) {
      var el = $('log');
      var time = new Date().toLocaleTimeString();
      var line = document.createElement('div');
      line.className = 'log-line' + (level ? ' log-' + level : '');
      line.textContent = '[' + time + '] ' + message;
      el.appendChild(line);
      el.scrollTop = el.scrollHeight;
    }

    function logBlock(title, text) {
      log(title);
      var el = $('log');
      var pre = document.createElement('div');
      pre.className = 'log-block';
      pre.textContent = text.replace(/\r\n/g, '\n').replace(/\n$/, '') || '(no output)';
      el.appendChild(pre);
      el.scrollTop = el.scrollHeight;
    }

    function setStep(id, status) {
      var el = $('step-' + id);
      if (!el) return;
      el.classList.remove('step-active', 'step-done', 'step-error');
      if (status) el.classList.add('step-' + status);
    }

    function setProgress(fraction, label) {
      var wrap = $('progress-wrap');
      if (fraction === null) { wrap.hidden = true; return; }
      wrap.hidden = false;
      $('progress-bar').style.width = Math.round(Math.max(0, Math.min(1, fraction)) * 100) + '%';
      $('progress-label').textContent = label || '';
    }

    function refreshButtons() {
      $('btn-connect').disabled = state.busy || !!state.conn || !navigator.usb;
      $('btn-connect-all').disabled = state.busy || !!state.conn || !navigator.usb;
      $('btn-disconnect').disabled = state.busy || !state.conn;
      $('btn-download').disabled = state.busy;
      $('btn-install').disabled = state.busy || !state.conn || !state.apkBytes;
      $('btn-forget-key').disabled = state.busy;
      var wifiBtn = $('btn-wifi-connect');
      if (wifiBtn) wifiBtn.disabled = state.busy || !!state.conn;
    }

    function setBusy(busy) {
      state.busy = busy;
      refreshButtons();
    }

    function fail(stepId, err) {
      setStep(stepId, 'error');
      log('ERROR: ' + (err && err.message ? err.message : String(err)), 'error');
    }

    /* ----- browser capability check ----- */

    function checkBrowser() {
      var problems = [];
      if (!window.isSecureContext) problems.push('This page is not in a secure context (HTTPS). WebUSB and WebCrypto require HTTPS.');
      if (!navigator.usb) problems.push('WebUSB is not available in this browser. Use Chrome or Edge on a desktop computer — Firefox, Safari, and phone browsers cannot do this.');
      if (!window.crypto || !crypto.subtle) problems.push('WebCrypto is not available in this browser.');
      if (!window.indexedDB) problems.push('IndexedDB is not available; the ADB key cannot be saved.');
      var banner = $('browser-warning');
      if (problems.length) {
        banner.hidden = false;
        banner.textContent = problems.join(' ');
        setStep('browser', 'error');
        problems.forEach(function (p) { log(p, 'error'); });
      } else {
        banner.hidden = true;
        setStep('browser', 'done');
        log('WebUSB + WebCrypto available. Nothing you do here sends device data anywhere; the whole install runs locally in this tab.');
      }
      refreshButtons();
    }

    /* ----- connect ----- */

    function openUsbDevice(device) {
      var found = findAdbInterface(device);
      if (!found) {
        throw new Error('This USB device has no ADB interface (class 255, subclass 66, protocol 1). ' +
          'Interfaces seen: ' + describeInterfaces(device) + '. ' +
          'Make sure USB debugging is on and the USB mode is not "charging only" / PTP-only.');
      }
      log('ADB interface ' + found.interfaceNumber + ', bulk IN endpoint ' +
        found.endpointIn + ', OUT endpoint ' + found.endpointOut + '.');
      return device.open().then(function () {
        if (!device.configuration ||
            device.configuration.configurationValue !== found.configurationValue) {
          return device.selectConfiguration(found.configurationValue);
        }
      }).then(function () {
        return device.claimInterface(found.interfaceNumber);
      }).then(function () {
        if (found.alternateSetting) {
          return device.selectAlternateInterface(found.interfaceNumber, found.alternateSetting)
            .catch(function () { /* many devices have only alt 0 */ });
        }
      }).then(function () {
        return found;
      }).catch(function (err) {
        throw new Error('Could not claim the ADB USB interface: ' + err.message +
          '. If the desktop ADB server or another program (Android Studio, a file-transfer app) ' +
          'is using the phone, close it / run "adb kill-server" and retry. On Windows the phone ' +
          'may need the WinUSB/Google USB driver for its ADB interface.');
      });
    }

    function connect(showAllDevices) {
      if (!navigator.usb) return;
      setBusy(true);
      setStep('connect', 'active');
      var request = showAllDevices
        ? navigator.usb.requestDevice({ filters: [] })
        : navigator.usb.requestDevice({
            filters: [{ classCode: 255, subclassCode: 66, protocolCode: 1 }]
          });
      request.then(function (device) {
        state.device = device;
        log('Selected USB device: ' + (device.manufacturerName || '?') + ' ' +
          (device.productName || '?') + ' (vendor 0x' +
          device.vendorId.toString(16) + ', product 0x' + device.productId.toString(16) + ').');
        return openUsbDevice(device).then(function (found) {
          return loadOrCreateHostKey(log).then(function (jwk) {
            var conn = new AdbConnection(device, found.interfaceNumber,
              found.endpointIn, found.endpointOut, log);
            setStep('authorize', 'active');
            return conn.connect(jwk, function () {
              log('>>> Look at the phone: tap "Allow" on the "Allow USB debugging?" prompt ' +
                '(tick "Always allow from this computer" to skip it next time).', 'warn');
            }).then(function () {
              state.conn = conn;
              setStep('connect', 'done');
              setStep('authorize', 'done');
              return identifyDevice(conn);
            });
          });
        });
      }).then(function () {
        setBusy(false);
      }).catch(function (err) {
        if (err && err.name === 'NotFoundError') {
          log('No device selected. If your phone was not listed: unlock it, enable USB debugging ' +
            '(Settings → About phone → tap Build number 7 times, then Developer options → USB debugging), ' +
            'use a data-capable cable, and try again. The "show all USB devices" option below helps ' +
            'with phones whose ADB interface does not match the standard filter.', 'warn');
          setStep('connect', null);
        } else {
          fail('connect', err);
        }
        if (state.device && !state.conn) {
          state.device.close().catch(function () {});
          state.device = null;
        }
        setBusy(false);
      });
    }

    function parseBanner(banner) {
      var out = {};
      var body = banner.replace(/^device::/, '');
      body.split(';').forEach(function (part) {
        var eq = part.indexOf('=');
        if (eq > 0) out[part.slice(0, eq)] = part.slice(eq + 1);
      });
      return out;
    }

    function identifyDevice(conn) {
      var props = parseBanner(conn.banner);
      if (props['ro.product.model']) {
        log('Banner model: ' + (props['ro.product.manufacturer'] || '') + ' ' +
          props['ro.product.model'] + ' (' + (props['ro.product.device'] || '?') + ')');
      }
      var cmd = 'getprop ro.product.manufacturer; getprop ro.product.model; ' +
        'getprop ro.product.device; getprop ro.build.version.release; getprop ro.build.version.sdk; ' +
        'ip -o -4 addr show wlan0 2>/dev/null | head -1';
      log('$ shell ' + cmd);
      return conn.shell(cmd, 30000).then(function (out) {
        logBlock('getprop output:', out);
        var lines = out.replace(/\r/g, '').trim().split('\n');
        var summary = $('device-summary');
        summary.hidden = false;
        var ipMatch = (lines[5] || '').match(/inet (\d+\.\d+\.\d+\.\d+)/);
        if (ipMatch && !$('wifi-ip').value) {
          $('wifi-ip').value = ipMatch[1];
          log('Phone Wi-Fi IP ' + ipMatch[1] + ' filled into the wireless section.');
        }
        summary.textContent = 'Connected: ' + [lines[0], lines[1]].filter(Boolean).join(' ') +
          (lines[2] ? ' (' + lines[2] + ')' : '') +
          (lines[3] ? ' — Android ' + lines[3] : '') +
          (lines[4] ? ' (API ' + lines[4] + ')' : '');
      });
    }

    function disconnect() {
      if (!state.conn) return;
      setBusy(true);
      state.conn.disconnect().then(function () {
        state.conn = null;
        state.device = null;
        $('device-summary').hidden = true;
        ['connect', 'authorize', 'upload', 'install', 'extras'].forEach(function (id) {
          setStep(id, null);
        });
        log('Disconnected.');
        setBusy(false);
      });
    }

    /* ----- download + verify APK ----- */

    function downloadApk() {
      setBusy(true);
      setStep('download', 'active');
      setProgress(0, 'Fetching version.json…');
      var meta;
      return fetch('version.json', { cache: 'no-store' }).then(function (res) {
        if (!res.ok) throw new Error('version.json fetch failed: HTTP ' + res.status);
        return res.json();
      }).then(function (json) {
        meta = json;
        if (!meta.apk || !meta.sha256) throw new Error('version.json is missing apk/sha256 fields');
        var url = new URL(meta.apk, window.location.href);
        if (url.origin !== window.location.origin) {
          throw new Error('version.json points at another origin (' + url.origin + '); refusing');
        }
        log('Latest Control: version ' + (meta.versionName || '?') +
          ' (code ' + (meta.versionCode || '?') + '), file ' + meta.apk +
          (meta.size ? ', ' + meta.size + ' bytes' : '') + '.');
        log('Expected SHA-256: ' + meta.sha256);
        return fetch(url.href, { cache: 'no-store' });
      }).then(function (res) {
        if (!res.ok) throw new Error('APK fetch failed: HTTP ' + res.status);
        var total = Number(res.headers.get('Content-Length')) || meta.size || 0;
        if (!res.body || !res.body.getReader) {
          return res.arrayBuffer().then(function (buf) { return new Uint8Array(buf); });
        }
        var reader = res.body.getReader();
        var chunks = [];
        var received = 0;
        function pump() {
          return reader.read().then(function (result) {
            if (result.done) {
              var bytes = new Uint8Array(received);
              var offset = 0;
              chunks.forEach(function (c) { bytes.set(c, offset); offset += c.length; });
              return bytes;
            }
            chunks.push(result.value);
            received += result.value.length;
            if (total) {
              setProgress(received / total,
                'Downloading APK… ' + Math.round(received / total * 100) + '% (' +
                (received / 1048576).toFixed(1) + ' / ' + (total / 1048576).toFixed(1) + ' MB)');
            } else {
              setProgress(0.5, 'Downloading APK… ' + (received / 1048576).toFixed(1) + ' MB');
            }
            return pump();
          });
        }
        return pump();
      }).then(function (bytes) {
        if (meta.size && bytes.length !== meta.size) {
          throw new Error('APK size mismatch: got ' + bytes.length +
            ' bytes, version.json says ' + meta.size + '. Aborting.');
        }
        setProgress(1, 'Verifying SHA-256…');
        return crypto.subtle.digest('SHA-256', bytes).then(function (digest) {
          var actual = hexEncode(new Uint8Array(digest));
          log('Downloaded SHA-256: ' + actual);
          if (actual.toLowerCase() !== String(meta.sha256).toLowerCase()) {
            throw new Error('SHA-256 mismatch — the downloaded APK does not match version.json. ' +
              'Aborting; nothing was sent to the phone.');
          }
          state.apkBytes = bytes;
          state.apkMeta = meta;
          setStep('download', 'done');
          setProgress(null);
          log('APK verified (' + bytes.length + ' bytes). Ready to install.', 'ok');
        });
      }).catch(function (err) {
        state.apkBytes = null;
        state.apkMeta = null;
        setProgress(null);
        fail('download', err);
      }).then(function () {
        setBusy(false);
      });
    }

    /* ----- install + extras ----- */

    function runShellLogged(conn, command, timeoutMs) {
      log('$ shell ' + command);
      return conn.shell(command, timeoutMs || 60000).then(function (out) {
        logBlock('output:', out);
        return out;
      });
    }

    function install() {
      if (!state.conn || !state.apkBytes) return;
      var conn = state.conn;
      var opts = {
        deviceOwner: $('opt-device-owner').checked,
        permissions: $('opt-permissions').checked,
        wireless: $('opt-wireless').checked,
        home: $('opt-home').checked
      };
      setBusy(true);
      setStep('upload', 'active');
      setProgress(0, 'Uploading APK to phone…');
      var started = Date.now();
      conn.pushFile(state.apkBytes, REMOTE_APK_PATH, function (sent, total) {
        setProgress(sent / total, 'Uploading APK to phone… ' +
          Math.round(sent / total * 100) + '% (' +
          (sent / 1048576).toFixed(1) + ' / ' + (total / 1048576).toFixed(1) + ' MB)');
      }).then(function () {
        setStep('upload', 'done');
        setProgress(null);
        log('Upload finished in ' + ((Date.now() - started) / 1000).toFixed(1) + 's.');
        setStep('install', 'active');
        return runShellLogged(conn,
          'pm install -r -d ' + REMOTE_APK_PATH + '; echo EXIT:$?', 300000);
      }).then(function (out) {
        var success = /Success/.test(out) && /EXIT:0\b/.test(out);
        if (!success) {
          var failure = out.match(/Failure[^\n]*/);
          throw new Error('pm install did not report Success' +
            (failure ? ': ' + failure[0] : '') +
            '. The exact device output is in the log above.');
        }
        setStep('install', 'done');
        log('Control installed.', 'ok');
        return runExtras(conn, opts);
      }).then(function () {
        setStep('done', 'done');
        log('All done. Open Control on the phone to finish setup.', 'ok');
      }).catch(function (err) {
        setProgress(null);
        var active = document.querySelector('.step-active');
        fail(active ? active.id.replace('step-', '') : 'install', err);
      }).then(function () {
        setBusy(false);
      });
    }

    function runExtras(conn, opts) {
      var any = opts.deviceOwner || opts.permissions || opts.wireless || opts.home;
      if (!any) {
        setStep('extras', 'done');
        log('No optional extras selected; skipping.');
        return Promise.resolve();
      }
      setStep('extras', 'active');
      var chain = Promise.resolve();

      if (opts.permissions) {
        chain = chain.then(function () {
          log('Granting runtime permissions (failures are logged and are usually harmless — ' +
            'Android version differences and undeclared permissions fail this way)…');
          var seq = Promise.resolve();
          PERMISSIONS.forEach(function (perm) {
            seq = seq.then(function () {
              return runShellLogged(conn,
                'pm grant ' + PACKAGE_NAME + ' android.permission.' + perm + '; echo EXIT:$?',
                30000).catch(function (err) {
                log('pm grant ' + perm + ' error: ' + err.message, 'warn');
              });
            });
          });
          return seq;
        });
      }

      if (opts.home) {
        chain = chain.then(function () {
          return runShellLogged(conn,
            'cmd role add-role-holder android.app.role.HOME ' + PACKAGE_NAME + '; echo EXIT:$?',
            30000).then(function () {
            return runShellLogged(conn,
              'cmd role get-role-holders android.app.role.HOME; echo EXIT:$?', 30000);
          }).catch(function (err) {
            log('Setting home app failed: ' + err.message +
              ' — you can also pick Control under Settings → Apps → Default apps → Home app.', 'warn');
          });
        });
      }

      if (opts.wireless) {
        chain = chain.then(function () {
          return runShellLogged(conn,
            'settings put global adb_wifi_enabled 1; echo EXIT:$?', 30000)
            .then(function () {
              return runShellLogged(conn,
                'settings get global adb_wifi_enabled; echo EXIT:$?', 30000);
            })
            .then(function () {
              log('Wireless debugging flag set. On Android 11+ you may still need to confirm ' +
                'or pair under Developer options → Wireless debugging; the flag alone does not ' +
                'pair a new computer.', 'warn');
            })
            .catch(function (err) {
              log('Enabling wireless debugging failed: ' + err.message, 'warn');
            });
        });
      }

      if (opts.deviceOwner) {
        chain = chain.then(function () {
          log('Setting device owner. This only works on a phone with no accounts added ' +
            '(fresh / factory-reset state); otherwise Android refuses and the exact error ' +
            'is logged below.', 'warn');
          return runShellLogged(conn,
            'dpm set-device-owner ' + ADMIN_COMPONENT + '; echo EXIT:$?', 60000)
            .then(function (out) {
              if (/Success/.test(out)) log('Device owner set.', 'ok');
              else log('Device owner was not set (see output above). ' +
                'The QR provisioning path below is the reliable way on a fresh phone.', 'warn');
            })
            .catch(function (err) {
              log('dpm set-device-owner failed: ' + err.message, 'warn');
            });
        });
      }

      return chain.then(function () {
        setStep('extras', 'done');
      });
    }

    /* ----- QR provisioning ----- */

    var PROVISIONING_PAYLOAD = {
      'android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME': ADMIN_COMPONENT,
      'android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION':
        'https://launcher.eyeknow.app/control-launcher.apk',
      'android.app.extra.PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM':
        '9kY3ffY59517z5MLLyr0-l-WijrgfIKO6JbMXzcqHFI=',
      'android.app.extra.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED': true,
      'android.app.extra.PROVISIONING_SKIP_ENCRYPTION': true
    };

    function renderQr() {
      var text = JSON.stringify(PROVISIONING_PAYLOAD);
      $('qr-payload').value = text;
      var box = $('qr-box');
      if (typeof qrcode === 'undefined') {
        box.innerHTML = '';
        var p = document.createElement('p');
        p.className = 'qr-fallback-note';
        p.textContent = 'The QR library (cdnjs) did not load, so no QR code can be drawn. ' +
          'The exact payload text is below — it can be turned into a QR code with any QR generator.';
        box.appendChild(p);
        return;
      }
      var levels = ['M', 'L'];
      for (var i = 0; i < levels.length; i++) {
        try {
          var qr = qrcode(0, levels[i]); // type 0 = auto-size (qrcode-generator >= 1.4)
          qr.addData(text);
          qr.make();
          box.innerHTML = qr.createSvgTag({ cellSize: 6, margin: 16, scalable: true });
          var svg = box.querySelector('svg');
          if (svg) {
            svg.setAttribute('role', 'img');
            svg.setAttribute('aria-label', 'QR code for Control device-owner provisioning');
            svg.style.width = '100%';
            svg.style.height = 'auto';
            svg.style.background = '#fff';
          }
          return;
        } catch (err) {
          // fall through to lower error-correction level
        }
      }
      box.textContent = 'QR generation failed for this payload; use the payload text below.';
    }


    /* ----- same-device detection ----- */

    function deviceEnv(extra) {
      var env = extra || {};
      try { env.coarsePointer = window.matchMedia('(pointer: coarse)').matches; } catch (e) {}
      try { env.minScreenSide = Math.min(screen.width || 9999, screen.height || 9999); } catch (e) {}
      return env;
    }

    function showDeviceDetection(extra) {
      var ctx = detectDeviceContext(navigator, deviceEnv(extra));
      var el = $('device-detect');
      if (!el) return ctx; /* stale cached HTML without the banner */
      var html;
      if (ctx.kind === 'android-phone') {
        html = '<b>You are on an Android phone</b> — likely the very phone ' +
          'Control would install onto. A phone browser cannot ADB-install ' +
          'onto itself (no WebUSB host road to its own ADB interface), so ' +
          'use one of these instead: <a href="control-launcher.apk" download>download ' +
          'the APK on this phone</a> and open it to install; open this page ' +
          'on a computer and connect this phone over USB or wireless ADB ' +
          'below; or, on a fresh phone, scan the QR code below from ' +
          'another screen during first setup.';
      } else if (ctx.kind === 'ios-device') {
        html = '<b>You are on an iPhone/iPad.</b> Control for Android ' +
          'installs from a desktop browser — open this page on a computer ' +
          'and connect the Android phone over USB or wireless ADB. ' +
          '(Control for iPhone is a separate companion; see the home page.)';
      } else if (ctx.isPhone) {
        html = '<b>You appear to be on a phone.</b> The USB installer needs ' +
          'Chrome/Edge on a desktop computer; on this device, download the ' +
          'APK directly or use the wireless commands below from a computer.';
      } else if (ctx.hasWebUsb) {
        html = '<b>Desktop browser with WebUSB detected</b> — you can ' +
          'install onto a connected Android phone right here, over USB ' +
          'below or wireless ADB further down.' +
          (ctx.hasRawSockets ? ' This browser also exposes raw sockets, so wireless connect can talk to the phone directly.' : '');
      } else {
        html = '<b>Desktop browser without WebUSB</b> (' + ctx.platform + '). ' +
          'USB install needs Chrome or Edge; the wireless section below can ' +
          'still build the exact adb pair/connect/install commands for ' +
          'this computer.';
      }
      el.innerHTML = html;
      el.hidden = false;
      log('Device detection: ' + ctx.kind + ', platform ' + ctx.platform +
        ', WebUSB ' + (ctx.hasWebUsb ? 'yes' : 'no') +
        ', raw sockets ' + (ctx.hasRawSockets ? 'yes' : 'no') + '.');
      return ctx;
    }

    /* Refine with UA-CH high-entropy values when available, and report
       USB devices the browser already has permission for — a plugged-in
       phone this page was previously authorized for shows up here even
       before Connect is pressed. New plug-ins are announced live. */
    function refineDeviceDetection() {
      var uaData = navigator.userAgentData;
      if (uaData && uaData.getHighEntropyValues) {
        uaData.getHighEntropyValues(['platform', 'mobile', 'model'])
          .then(function (v) { showDeviceDetection(v); })
          .catch(function () { /* sync detection already shown */ });
      }
      if (!navigator.usb) return;
      function describeUsb(d) {
        return (d.productName || 'USB device') +
          (d.manufacturerName ? ' (' + d.manufacturerName + ')' : '') +
          ' [' + d.vendorId.toString(16) + ':' + d.productId.toString(16) + ']';
      }
      if (navigator.usb.getDevices) {
        navigator.usb.getDevices().then(function (devices) {
          if (devices && devices.length) {
            log('USB device(s) this page already has permission for: ' +
              devices.map(describeUsb).join(', ') +
              '. Press 1 · Connect phone to use it.', 'ok');
            var el = $('device-detect');
            if (el) {
              el.innerHTML += ' <b>Already-authorized USB device present:</b> ' +
                devices.map(describeUsb).join(', ') + '.';
            }
          } else {
            log('No previously-authorized USB device present yet. Plug the ' +
              'phone in (unlocked, USB debugging on), then press ' +
              '1 · Connect phone and pick it in the chooser.');
          }
        }).catch(function (err) {
          log('USB presence check failed: ' + err.message, 'warn');
        });
      }
      if (navigator.usb.addEventListener) {
        navigator.usb.addEventListener('connect', function (event) {
          log('USB device plugged in: ' + describeUsb(event.device) +
            '. Press 1 · Connect phone to use it.', 'ok');
        });
      }
    }

    /* ----- wireless ADB ----- */

    function wirelessFields() {
      return validateWirelessFields({
        ip: $('wifi-ip').value,
        pairPort: $('wifi-pair-port').value,
        pairCode: $('wifi-pair-code').value,
        connectPort: $('wifi-connect-port').value
      });
    }

    function showWirelessCommands(f) {
      var apkUrl = new URL('control-launcher.apk', window.location.href).href;
      var text = buildWirelessCommands(f, apkUrl);
      var pre = $('wifi-commands');
      pre.textContent = text;
      pre.hidden = false;
      $('btn-wifi-copy').disabled = false;
      return text;
    }

    function buildCommands() {
      var f = wirelessFields();
      if (!f.ok) { f.errors.forEach(function (e) { log(e, 'error'); }); return; }
      showWirelessCommands(f);
      log('Wireless commands built. Run them in a terminal with Android ' +
        'platform-tools (adb) installed, phone and computer on the same ' +
        'Wi-Fi. Keep the phone pairing dialog open for the pair step.');
      if (!f.connectPort) {
        log('No connect port entered: after pairing, read the connect port ' +
          'from the Wireless debugging screen and replace <connect-port>.', 'warn');
      }
    }

    function connectWireless() {
      var f = wirelessFields();
      if (!f.ok) { f.errors.forEach(function (e) { log(e, 'error'); }); return; }
      if (!f.connectPort) {
        log('Wireless connect needs the connect port (separate from the ' +
          'pairing port, shown on the Wireless debugging screen).', 'error');
        showWirelessCommands(f);
        return;
      }
      if (typeof TCPSocket === 'undefined') {
        log('This browser cannot open raw TCP sockets, so this page cannot ' +
          'speak wireless ADB directly (wireless debugging is TLS over raw ' +
          'TCP; fetch/WebSocket cannot carry it, and Direct Sockets is ' +
          'limited to Isolated Web Apps / flagged Chromium). Use the adb ' +
          'commands below instead — they do the same job from this ' +
          'computer.', 'warn');
        showWirelessCommands(f);
        return;
      }
      setBusy(true);
      setStep('connect', 'active');
      log('Opening raw TCP socket to ' + f.ip + ':' + f.connectPort + ' …');
      var socket;
      try {
        socket = new TCPSocket(f.ip, Number(f.connectPort));
      } catch (err) {
        setBusy(false);
        fail('connect', err);
        showWirelessCommands(f);
        return;
      }
      socket.opened.then(function (info) {
        var writer = info.writable.getWriter();
        var conn = new AdbConnection(null, 0, 0, 0, log);
        conn._transport = {
          readable: info.readable,
          send: function (bytes) { return writer.write(bytes); },
          close: function () {
            try { writer.releaseLock(); } catch (e) {}
            return socket.close().catch(function () {});
          }
        };
        return loadOrCreateHostKey(log).then(function (jwk) {
          setStep('authorize', 'active');
          return conn.connect(jwk, function () {
            log('>>> Watch the phone for an authorization prompt.', 'warn');
          }).then(function () {
            state.conn = conn;
            state.device = null;
            setStep('connect', 'done');
            setStep('authorize', 'done');
            log('Wireless ADB connected to ' + f.ip + ':' + f.connectPort +
              '. Download the APK and install as usual.', 'ok');
            return identifyDevice(conn);
          });
        });
      }).then(function () {
        setBusy(false);
      }).catch(function (err) {
        fail('connect', err);
        log('If that port is the TLS wireless-debugging port, a browser ' +
          'socket cannot complete its handshake — the legacy plaintext ' +
          'road is `adb tcpip 5555` over USB once, then connect to port ' +
          '5555. Otherwise use the adb commands below.', 'warn');
        showWirelessCommands(f);
        setBusy(false);
      });
    }

    /* ----- wiring ----- */

    function initPage() {
      /* Each step isolated: one failure (stale cached HTML missing an
         element, QR CDN down, …) must not kill detection or wiring. */
      [showDeviceDetection, refineDeviceDetection, checkBrowser, renderQr]
        .forEach(function (step) {
          try { step(); } catch (err) {
            try { log('Page init step failed: ' + err.message, 'warn'); } catch (e) {}
          }
        });
      $('btn-connect').addEventListener('click', function () { connect(false); });
      $('btn-connect-all').addEventListener('click', function () { connect(true); });
      $('btn-disconnect').addEventListener('click', disconnect);
      $('btn-wifi-connect').addEventListener('click', connectWireless);
      $('btn-wifi-commands').addEventListener('click', buildCommands);
      $('btn-wifi-copy').addEventListener('click', function () {
        navigator.clipboard.writeText($('wifi-commands').textContent).then(function () {
          log('Wireless adb commands copied.');
        }).catch(function () {
          log('Clipboard copy failed; select the commands manually.', 'warn');
        });
      });
      $('btn-download').addEventListener('click', downloadApk);
      $('btn-install').addEventListener('click', install);
      $('btn-forget-key').addEventListener('click', function () {
        idbDelete(IDB_KEY_ID).then(function () {
          log('Saved ADB host key deleted from this browser. The phone will show the ' +
            'RSA prompt again next time (and the old key stays authorized on the phone ' +
            'until you revoke USB debugging authorizations there).');
        }).catch(function (err) {
          log('Could not delete saved key: ' + err.message, 'error');
        });
      });
      $('btn-copy-log').addEventListener('click', function () {
        var text = Array.from($('log').children).map(function (el) {
          return el.textContent;
        }).join('\n');
        navigator.clipboard.writeText(text).then(function () {
          log('Log copied to clipboard.');
        }).catch(function () {
          log('Clipboard copy failed; select the log text manually.', 'warn');
        });
      });
      $('btn-clear-log').addEventListener('click', function () {
        $('log').innerHTML = '';
      });
      $('btn-copy-payload').addEventListener('click', function () {
        var ta = $('qr-payload');
        ta.select();
        navigator.clipboard.writeText(ta.value).then(function () {
          log('Provisioning payload copied.');
        }).catch(function () {
          document.execCommand('copy');
          log('Provisioning payload copied (fallback).');
        });
      });
      if (navigator.usb && navigator.usb.addEventListener) {
        navigator.usb.addEventListener('disconnect', function (event) {
          if (state.device && event.device === state.device) {
            log('Phone disconnected (USB).', 'warn');
            state.conn = null;
            state.device = null;
            $('device-summary').hidden = true;
            refreshButtons();
          }
        });
      }
      refreshButtons();
    }

    /* defer normally runs before DOMContentLoaded, but a cached/async
       load can land after it — then the listener would never fire and
       the page (detection included) would stay inert. */
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', initPage);
    } else {
      initPage();
    }
  })();
}
