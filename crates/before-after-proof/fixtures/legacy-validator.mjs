import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const GENESIS_PREV = '0'.repeat(64);
const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;
const EMAIL_RE = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i;
const PRIVATE_KEY_RE = new RegExp('-----BEG' + 'IN [A-Z0-9 ]*PRI' + 'VATE KEY-----|BEG' + 'IN [A-Z ]*PRI' + 'VATE KEY', 'i');
// Legacy 1 MiB body cap (4x larger than Rust 256 KiB cap)
const MAX_BODY_BYTES = 1024 * 1024;

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

export function spkiFingerprint(publicKeyPem) {
  const der = crypto.createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(der).digest('hex');
}

export function canonicalJson(value) {
  if (Array.isArray(value)) return value.map(canonicalJson);
  if (value !== null && typeof value === 'object') {
    const out = {};
    for (const k of Object.keys(value).sort()) {
      if (value[k] !== undefined) out[k] = canonicalJson(value[k]);
    }
    return out;
  }
  return value;
}

export function canonicalString(value) {
  return JSON.stringify(canonicalJson(value));
}

export function hashLeaf(canonicalPayload) {
  const bytes = Buffer.isBuffer(canonicalPayload)
    ? canonicalPayload
    : Buffer.from(String(canonicalPayload), 'utf8');
  return crypto
    .createHash('sha256')
    .update(Buffer.concat([Buffer.from([0x00]), bytes]))
    .digest('hex');
}

export function hashNode(leftHex, rightHex) {
  const left = Buffer.from(leftHex, 'hex');
  const right = Buffer.from(rightHex, 'hex');
  return crypto
    .createHash('sha256')
    .update(Buffer.concat([Buffer.from([0x01]), left, right]))
    .digest('hex');
}

export function buildMerkleRoot(leafHashes) {
  if (!leafHashes || leafHashes.length === 0) {
    return GENESIS_PREV;
  }
  let current = [...leafHashes];
  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = i + 1 < current.length ? current[i + 1] : current[i];
      next.push(hashNode(left, right));
    }
    current = next;
  }
  return current[0];
}

function findPiiViolation(value, pathPrefix = 'payload') {
  if (value === null || value === undefined) return null;
  if (typeof value === 'string') {
    if (EMAIL_RE.test(value)) {
      return `Email address detected in ${pathPrefix}`;
    }
    if (PRIVATE_KEY_RE.test(value)) {
      return `Private key material detected in ${pathPrefix}`;
    }
    return null;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      const hit = findPiiViolation(value[i], `${pathPrefix}[${i}]`);
      if (hit) return hit;
    }
    return null;
  }
  if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      const hit = findPiiViolation(v, `${pathPrefix}.${k}`);
      if (hit) return hit;
    }
  }
  return null;
}

function loadOrCreateKeypair(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true });
  const privPath = path.join(dataDir, 'validator.priv.pem');
  const pubPath = path.join(dataDir, 'validator.pub.pem');

  if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
    try {
      fs.chmodSync(privPath, 0o600);
    } catch {
      // Ignore chmod errors on platforms where POSIX modes are unsupported
    }
    const privateKeyPem = fs.readFileSync(privPath, 'utf8');
    const publicKeyPem = fs.readFileSync(pubPath, 'utf8');
    const privateKey = crypto.createPrivateKey(privateKeyPem);
    const pubKeyFingerprint = spkiFingerprint(publicKeyPem);
    return { privateKey, privateKeyPem, publicKeyPem, pubKeyFingerprint, privPath, pubPath };
  }

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });

  fs.writeFileSync(privPath, privateKey, { encoding: 'utf8', mode: 0o600 });
  try {
    fs.chmodSync(privPath, 0o600);
  } catch {
    // Ignore chmod errors on non-POSIX filesystems
  }
  fs.writeFileSync(pubPath, publicKey, { encoding: 'utf8', mode: 0o644 });

  return {
    privateKey: crypto.createPrivateKey(privateKey),
    privateKeyPem: privateKey,
    publicKeyPem: publicKey,
    pubKeyFingerprint: spkiFingerprint(publicKey),
    privPath,
    pubPath
  };
}

function loadBlocks(blocksPath) {
  if (!fs.existsSync(blocksPath)) return [];
  const raw = fs.readFileSync(blocksPath, 'utf8').trim();
  if (!raw) return [];
  return raw.split(/\r?\n/).map((line, idx) => {
    try {
      return JSON.parse(line);
    } catch {
      throw new Error(`Malformed JSONL in blocks.jsonl at line ${idx + 1}`);
    }
  });
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        const err = new Error('Payload too large');
        err.statusCode = 413;
        reject(err);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        if (!text.trim()) {
          const err = new Error('Empty request body');
          err.statusCode = 400;
          reject(err);
          return;
        }
        resolve(JSON.parse(text));
      } catch {
        const err = new Error('Invalid JSON body');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', (err) => reject(err));
  });
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store'
  });
  res.end(body);
}

/**
 * Legacy Node HTTP validator fixture (sanitized reproduction of pre-Rust validator-server.mjs).
 */
export function createValidatorServer({
  validatorId = process.env.VALIDATOR_ID || 'val-legacy-local',
  chainId = process.env.CHAIN_ID || 'schrodinger-proof-v1',
  dataDir = process.env.DATA_DIR || './data',
  host = process.env.HOST || '127.0.0.1',
  port = Number(process.env.PORT || 0)
} = {}) {
  const startedAtMs = Date.now();
  const keys = loadOrCreateKeypair(dataDir);
  const blocksPath = path.join(dataDir, 'blocks.jsonl');
  const blocks = loadBlocks(blocksPath);
  const signedByHeight = new Map();
  for (const b of blocks) {
    if (b?.header && Number.isInteger(b.header.height)) {
      signedByHeight.set(b.header.height, b);
    }
  }

  let writeQueue = Promise.resolve();

  function getHeadRecord() {
    return blocks.length > 0 ? blocks[blocks.length - 1] : null;
  }

  function validateAndSignBlock(body) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return { status: 400, payload: { ok: false, error: 'invalid_request_body' } };
    }

    const header = body.blockHeader ?? body.header;
    const blockHash = body.blockHash;
    const transactions = body.transactions;

    if (!header || typeof header !== 'object' || Array.isArray(header)) {
      return { status: 400, payload: { ok: false, error: 'missing_block_header' } };
    }
    if (typeof blockHash !== 'string' || !SHA256_HEX_RE.test(blockHash)) {
      return { status: 400, payload: { ok: false, error: 'invalid_block_hash' } };
    }
    if (!Array.isArray(transactions)) {
      return { status: 400, payload: { ok: false, error: 'transactions_must_be_array' } };
    }

    if (header.chainId !== chainId) {
      return {
        status: 400,
        payload: {
          ok: false,
          error: 'chain_id_mismatch',
          expectedChainId: chainId,
          receivedChainId: header.chainId ?? null
        }
      };
    }

    if (!Number.isInteger(header.height) || header.height < 0) {
      return { status: 400, payload: { ok: false, error: 'invalid_height' } };
    }

    if (typeof header.prevBlockHash !== 'string' || !SHA256_HEX_RE.test(header.prevBlockHash)) {
      return { status: 400, payload: { ok: false, error: 'invalid_prev_block_hash' } };
    }

    const normalizedBlockHash = blockHash.toLowerCase();
    const expectedBlockHash = sha256Hex(canonicalString(header));
    if (normalizedBlockHash !== expectedBlockHash) {
      return {
        status: 400,
        payload: {
          ok: false,
          error: 'block_hash_mismatch',
          expectedBlockHash,
          receivedBlockHash: normalizedBlockHash
        }
      };
    }

    if (header.txCount !== undefined && header.txCount !== transactions.length) {
      return {
        status: 400,
        payload: {
          ok: false,
          error: 'tx_count_mismatch',
          expectedTxCount: transactions.length,
          receivedTxCount: header.txCount
        }
      };
    }

    const piiHit = findPiiViolation({ header, transactions });
    if (piiHit) {
      return {
        status: 422,
        payload: {
          ok: false,
          error: 'pii_or_secret_rejected',
          detail: piiHit
        }
      };
    }

    const leafHashes = [];
    for (let i = 0; i < transactions.length; i += 1) {
      const tx = transactions[i];
      if (!tx || typeof tx !== 'object' || Array.isArray(tx)) {
        return { status: 400, payload: { ok: false, error: 'invalid_transaction', index: i } };
      }
      if (tx.txHash !== undefined) {
        if (typeof tx.txHash !== 'string' || !SHA256_HEX_RE.test(tx.txHash)) {
          return { status: 400, payload: { ok: false, error: 'invalid_tx_hash', index: i } };
        }
        const { txHash, ...txCore } = tx;
        const calcLeaf = hashLeaf(canonicalString(txCore));
        if (calcLeaf !== txHash.toLowerCase()) {
          return {
            status: 400,
            payload: {
              ok: false,
              error: 'tx_leaf_hash_mismatch',
              index: i,
              expectedTxHash: calcLeaf,
              receivedTxHash: txHash
            }
          };
        }
        leafHashes.push(calcLeaf);
      } else {
        leafHashes.push(hashLeaf(canonicalString(tx)));
      }
    }

    const expectedMerkleRoot = transactions.length === 0 ? GENESIS_PREV : buildMerkleRoot(leafHashes);
    if (String(header.merkleRoot || '').toLowerCase() !== expectedMerkleRoot) {
      return {
        status: 400,
        payload: {
          ok: false,
          error: 'merkle_root_mismatch',
          expectedMerkleRoot,
          receivedMerkleRoot: header.merkleRoot ?? null
        }
      };
    }

    const existingAtHeight = signedByHeight.get(header.height);
    if (existingAtHeight) {
      if (existingAtHeight.blockHash !== normalizedBlockHash) {
        return {
          status: 409,
          payload: {
            ok: false,
            validatorId,
            error: 'equivocation_detected',
            height: header.height,
            existingBlockHash: existingAtHeight.blockHash,
            conflictingBlockHash: normalizedBlockHash
          }
        };
      }
      return {
        status: 200,
        payload: {
          ok: true,
          idempotent: true,
          validatorId,
          chainId,
          height: header.height,
          blockHash: existingAtHeight.blockHash,
          merkleRoot: expectedMerkleRoot,
          pubKeyFingerprint: keys.pubKeyFingerprint,
          sig: existingAtHeight.sig,
          signature: existingAtHeight.sig,
          signedAt: existingAtHeight.signedAt
        }
      };
    }

    const head = getHeadRecord();
    if (!head) {
      if (header.height === 0 && header.prevBlockHash.toLowerCase() !== GENESIS_PREV) {
        return {
          status: 400,
          payload: {
            ok: false,
            error: 'prev_block_hash_mismatch',
            expectedPrevBlockHash: GENESIS_PREV,
            receivedPrevBlockHash: header.prevBlockHash
          }
        };
      }
    } else {
      if (header.height !== head.header.height + 1) {
        return {
          status: 409,
          payload: {
            ok: false,
            error: 'non_monotonic_height',
            expectedHeight: head.header.height + 1,
            receivedHeight: header.height
          }
        };
      }
      if (header.prevBlockHash.toLowerCase() !== head.blockHash) {
        return {
          status: 409,
          payload: {
            ok: false,
            error: 'prev_block_hash_mismatch',
            expectedPrevBlockHash: head.blockHash,
            receivedPrevBlockHash: header.prevBlockHash
          }
        };
      }
    }

    const sig = crypto.sign(null, Buffer.from(normalizedBlockHash, 'utf8'), keys.privateKey).toString('base64');
    const signedAt = new Date().toISOString();
    const record = {
      header,
      blockHash: normalizedBlockHash,
      merkleRoot: expectedMerkleRoot,
      txCount: transactions.length,
      validatorId,
      pubKeyFingerprint: keys.pubKeyFingerprint,
      sig,
      signedAt
    };

    fs.appendFileSync(blocksPath, `${JSON.stringify(record)}\n`, 'utf8');
    blocks.push(record);
    signedByHeight.set(header.height, record);

    return {
      status: 200,
      payload: {
        ok: true,
        validatorId,
        chainId,
        height: header.height,
        blockHash: normalizedBlockHash,
        merkleRoot: expectedMerkleRoot,
        pubKeyFingerprint: keys.pubKeyFingerprint,
        sig,
        signature: sig,
        signedAt
      }
    };
  }

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = url.pathname;

    if (req.method === 'GET' && pathname === '/health') {
      const head = getHeadRecord();
      return sendJson(res, 200, {
        ok: true,
        status: 'healthy',
        engine: 'legacy-node-http',
        validatorId,
        chainId,
        pubKeyFingerprint: keys.pubKeyFingerprint,
        height: head ? head.header.height : -1,
        headHeight: head ? head.header.height : -1,
        latestBlockHash: head ? head.blockHash : null,
        signedBlocks: blocks.length,
        uptimeSeconds: Math.floor((Date.now() - startedAtMs) / 1000),
        ts: new Date().toISOString()
      });
    }

    if (req.method === 'GET' && pathname === '/pubkey') {
      return sendJson(res, 200, {
        ok: true,
        validatorId,
        chainId,
        algorithm: 'Ed25519',
        pubKeyFingerprint: keys.pubKeyFingerprint,
        publicKeyPem: keys.publicKeyPem
      });
    }

    if (req.method === 'GET' && pathname === '/chain/head') {
      const head = getHeadRecord();
      return sendJson(res, 200, {
        ok: true,
        chainId,
        validatorId,
        height: head ? head.header.height : -1,
        latestBlockHash: head ? head.blockHash : null,
        count: blocks.length,
        head
      });
    }

    if (req.method === 'GET' && pathname === '/blocks') {
      const heightParam = url.searchParams.get('height');
      if (heightParam !== null) {
        const h = Number(heightParam);
        const match = Number.isInteger(h) ? signedByHeight.get(h) ?? null : null;
        return sendJson(res, 200, {
          ok: true,
          chainId,
          validatorId,
          count: match ? 1 : 0,
          blocks: match ? [match] : []
        });
      }
      const limitRaw = Number(url.searchParams.get('limit') || 50);
      const limit = Number.isFinite(limitRaw) && limitRaw > 0 ? Math.min(Math.floor(limitRaw), 500) : 50;
      return sendJson(res, 200, {
        ok: true,
        chainId,
        validatorId,
        count: blocks.length,
        blocks: blocks.slice(-limit)
      });
    }

    if (req.method === 'POST' && pathname === '/validate-and-sign') {
      try {
        const body = await readJsonBody(req);
        const result = await new Promise((resolve) => {
          writeQueue = writeQueue.then(() => resolve(validateAndSignBlock(body)));
        });
        return sendJson(res, result.status, result.payload);
      } catch (err) {
        return sendJson(res, err.statusCode || 400, {
          ok: false,
          error: err.message || 'bad_request'
        });
      }
    }

    return sendJson(res, 404, { ok: false, error: 'not_found' });
  });

  async function start() {
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => {
        server.off('error', reject);
        resolve();
      });
    });
    const addr = server.address();
    return {
      host: addr.address,
      port: addr.port,
      url: `http://${addr.address === '0.0.0.0' ? '127.0.0.1' : addr.address}:${addr.port}`,
      validatorId,
      pubKeyFingerprint: keys.pubKeyFingerprint,
      publicKeyPem: keys.publicKeyPem,
      privPath: keys.privPath,
      pubPath: keys.pubPath,
      blocksPath
    };
  }

  async function stop() {
    await new Promise((resolve) => server.close(() => resolve()));
  }

  return {
    server,
    start,
    stop,
    validatorId,
    pubKeyFingerprint: keys.pubKeyFingerprint,
    publicKeyPem: keys.publicKeyPem,
    blocksPath
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  const daemon = createValidatorServer();
  const info = await daemon.start();
  console.log(
    JSON.stringify({
      event: 'validator_started',
      validatorId: info.validatorId,
      host: info.host,
      port: info.port,
      pubKeyFingerprint: info.pubKeyFingerprint
    })
  );

  const shutdown = async () => {
    await daemon.stop();
    process.exit(0);
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}
