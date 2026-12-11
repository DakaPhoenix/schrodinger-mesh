// CSP-safe same-origin before-after.json fetcher, Ed25519 WebCrypto verifier, and DOM renderer.
(function () {
  'use strict';

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToHex(buf) {
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  function canonicalize(v) {
    if (Array.isArray(v)) return v.map(canonicalize);
    if (v !== null && typeof v === 'object') {
      const out = {};
      for (const k of Object.keys(v).sort()) {
        if (v[k] !== undefined) out[k] = canonicalize(v[k]);
      }
      return out;
    }
    return v;
  }

  async function sha256Hex(bytes) {
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return bytesToHex(digest);
  }

  async function verifyBeforeAfterSignature(doc) {
    const sig = doc && doc.signature;
    if (!sig || !sig.publicKeySpkiB64 || !sig.signatureB64 || !sig.payloadSha256) {
      return { ok: false, detail: 'Missing signature fields in before-after.json' };
    }

    const unsigned = {};
    for (const k of Object.keys(doc)) {
      if (k !== 'signature') unsigned[k] = doc[k];
    }

    const enc = new TextEncoder();
    const canonicalStr = JSON.stringify(canonicalize(unsigned));
    const computedSha = await sha256Hex(enc.encode(canonicalStr));
    if (computedSha !== sig.payloadSha256) {
      return { ok: false, detail: 'Payload SHA-256 mismatch against canonical JSON' };
    }

    const key = await crypto.subtle.importKey(
      'spki',
      b64ToBytes(sig.publicKeySpkiB64),
      { name: 'Ed25519' },
      false,
      ['verify']
    );
    const sigVerified = await crypto.subtle.verify(
      'Ed25519',
      key,
      b64ToBytes(sig.signatureB64),
      enc.encode(computedSha)
    );
    return {
      ok: sigVerified,
      fingerprint: sig.pubKeyFingerprint || '',
      payloadSha256: computedSha,
    };
  }

  function formatProofSides(p) {
    const leg = p.legacy || {};
    const rust = p.rust || {};
    switch (p.id) {
      case 'P1':
        return {
          legacyText: `HTTP ${leg.httpStatus} (accepted ${leg.payloadBytes} B in ${leg.latencyUs} us)`,
          rustText: `HTTP ${rust.httpStatus} (${rust.error} in ${rust.latencyUs} us)`,
        };
      case 'P2':
        return {
          legacyText: `TE+CL HTTP ${leg.teClHttpStatus} (${leg.teClBodyLen}B body); Chunked HTTP ${leg.chunkedHttpStatus}`,
          rustText: `TE+CL HTTP ${rust.teClHttpStatus} (${rust.teClError}); Chunked HTTP ${rust.chunkedHttpStatus}`,
        };
      case 'P3':
        return {
          legacyText: `${leg.samples} health probes: mean ${leg.healthMeanUs} us (no asm CT barrier)`,
          rustText: `${rust.samples}x${rust.iterationsPerSample || 250} ct_eq_bytes: mean ${rust.meanUs} us, ratio ${rust.varianceRatio}x`,
        };
      case 'P4':
        return {
          legacyText: `HTTP ${leg.httpStatus}: ${leg.algorithm} only (PQ absent)`,
          rustText: `HTTP ${rust.httpStatus}: ${rust.pqAlgorithm} + Ed25519 + ML-KEM-768 (${rust.mlDsaPubKeyBytes} B key)`,
        };
      case 'P5':
        return {
          legacyText: `HTTP ${leg.httpStatus} (${leg.error})`,
          rustText: `HTTP ${rust.httpStatus} ${rust.state} (kleene=${rust.kleene}, ${rust.latencyUs} us)`,
        };
      case 'P6':
        return {
          legacyText: `Node ${Math.round((leg.nodeBinaryBytes || 0) / 1024)} KB, RSS ${( (leg.rssBytes || 0) / (1024 * 1024) ).toFixed(2)} MB`,
          rustText: `Rust ${Math.round((rust.binaryBytes || 0) / 1024)} KB, RSS ${( (rust.rssBytes || 0) / (1024 * 1024) ).toFixed(2)} MB`,
        };
      default:
        return {
          legacyText: JSON.stringify(leg),
          rustText: JSON.stringify(rust),
        };
    }
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function renderProofCards(doc, sigRes) {
    const topBadge = document.getElementById('beforeAfterSigBadge');
    const summaryPill = document.getElementById('beforeAfterSummaryPill');
    const metaPill = document.getElementById('beforeAfterMetaPill');
    const detailEl = document.getElementById('beforeAfterSigDetail');
    const grid = document.getElementById('beforeAfterGrid');

    const passed = Number(doc.passed || 0);
    const total = Number(doc.total || 0);
    const allPass = passed === total && total > 0;

    if (topBadge) {
      topBadge.textContent = sigRes.ok
        ? `P1-P6 Ed25519 Verified (${passed}/${total})`
        : 'P1-P6 Signature Failed';
      topBadge.className = 'pill ' + (sigRes.ok ? 'ok' : 'bad');
    }

    if (summaryPill) {
      summaryPill.textContent = `${passed} / ${total} Side-by-Side Proofs`;
      summaryPill.className = 'pill ' + (allPass ? 'ok' : 'bad');
    }

    if (metaPill) {
      metaPill.textContent = `${doc.hostPlatform || 'host'} · ${doc.simdTier || 'simd'} · ${doc.generatedAt || ''}`;
      metaPill.className = 'pill ' + (sigRes.ok ? 'ok' : 'warn');
    }

    if (detailEl) {
      if (sigRes.ok) {
        detailEl.textContent = `Ed25519 Signature Verified in Browser | FP: ${sigRes.fingerprint.slice(0, 16)}... | SHA-256: ${sigRes.payloadSha256.slice(0, 24)}...`;
      } else {
        detailEl.textContent = `Signature verification failed: ${sigRes.detail || 'invalid signature'}`;
      }
    }

    if (!grid) return;
    while (grid.firstChild) grid.removeChild(grid.firstChild);

    for (const p of doc.proofs || []) {
      const card = el('article', 'ba-card');
      const head = el('div', 'ba-head');
      const leftHead = el('div');
      leftHead.appendChild(el('span', 'ba-id mono', p.id));
      leftHead.appendChild(el('span', 'ba-cwe mono', ` · ${p.cwe || ''}`));
      const pill = el('span', `pill ${p.passed ? 'ok' : 'bad'}`, p.passed ? 'PASS' : 'FAIL');
      head.appendChild(leftHead);
      head.appendChild(pill);

      const title = el('div', 'ba-title', p.title || '');
      const sides = formatProofSides(p);

      const compare = el('div', 'ba-compare');
      const legBox = el('div', 'ba-side legacy');
      legBox.appendChild(el('div', 'ba-side-label', 'Before (Legacy Node)'));
      legBox.appendChild(el('div', 'ba-side-val mono', sides.legacyText));

      const rustBox = el('div', 'ba-side rust');
      rustBox.appendChild(el('div', 'ba-side-label', 'After (Rust Node)'));
      rustBox.appendChild(el('div', 'ba-side-val mono', sides.rustText));

      compare.appendChild(legBox);
      compare.appendChild(rustBox);

      const delta = el('div', 'ba-delta', p.delta || p.evidence || '');

      card.appendChild(head);
      card.appendChild(title);
      card.appendChild(compare);
      card.appendChild(delta);
      grid.appendChild(card);
    }
  }

  let closureDoc = null;

  function statusPillClass(status) {
    if (status === 'ARCHITECTURAL_ELIMINATION' || status === 'MITIGATED_LOCALLY' || status === 'MITIGATED_FEDERATION_BOUNDARY') {
      return 'ok';
    }
    return 'warn';
  }

  function renderClosureMatrix() {
    if (!closureDoc) return;
    const filterEl = document.getElementById('closureFilter');
    const bodyEl = document.getElementById('closureBody');
    const pillEl = document.getElementById('closureSummaryPill');
    const detailEl = document.getElementById('closureSummaryDetail');
    if (!bodyEl) return;

    const filter = filterEl ? filterEl.value : 'ALL';
    const cveRows = (closureDoc.cves || []).map((c) => ({
      id: c.id,
      kind: `CVE · ${c.component}`,
      summary: c.summary,
      status: c.status,
      mitigation: c.mitigation,
      group: 'CVE',
    }));
    const issueRows = (closureDoc.issues || []).map((it) => ({
      id: it.id,
      kind: `Issue · ${it.repo}`,
      summary: it.title,
      status: it.status,
      mitigation: it.mitigation,
      group: 'ISSUE',
    }));

    let rows = [];
    if (filter === 'CVE') rows = cveRows;
    else if (filter === 'ISSUE') rows = issueRows;
    else rows = cveRows.concat(issueRows);

    const s = closureDoc.summary || {};
    if (pillEl) {
      pillEl.textContent = `${s.cveTotal || cveRows.length} CVEs + ${s.issueTotal || issueRows.length} Issues (${rows.length} shown)`;
      pillEl.className = 'pill ok';
    }
    if (detailEl) {
      detailEl.textContent = `Total: ${s.totalEntries || rows.length} | Architectural Eliminations: ${s.architecturalEliminations || 0} | Mitigated Locally: ${s.mitigatedLocally || 0} | Upstream Tracked: ${s.upstreamTracked || 0}`;
    }

    while (bodyEl.firstChild) bodyEl.removeChild(bodyEl.firstChild);
    for (const r of rows) {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', r.id));
      tr.appendChild(el('td', '', r.kind));
      tr.appendChild(el('td', '', r.summary));
      const statusTd = el('td');
      statusTd.appendChild(el('span', `pill ${statusPillClass(r.status)}`, r.status));
      tr.appendChild(statusTd);
      tr.appendChild(el('td', '', r.mitigation));
      bodyEl.appendChild(tr);
    }
  }

  async function loadBeforeAfter() {
    try {
      const resp = await fetch('./before-after.json', { cache: 'no-store' });
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      const doc = await resp.json();
      const sigRes = await verifyBeforeAfterSignature(doc);
      renderProofCards(doc, sigRes);
    } catch (err) {
      const detailEl = document.getElementById('beforeAfterSigDetail');
      const topBadge = document.getElementById('beforeAfterSigBadge');
      if (detailEl) detailEl.textContent = `Unable to load before-after.json: ${err}`;
      if (topBadge) {
        topBadge.textContent = 'P1-P6 Load Error';
        topBadge.className = 'pill bad';
      }
    }
  }

  async function loadClosureMatrix() {
    const filterEl = document.getElementById('closureFilter');
    if (filterEl) filterEl.addEventListener('change', renderClosureMatrix);
    try {
      const resp = await fetch('./beeper-closure.json', { cache: 'no-store' });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      closureDoc = await resp.json();
      renderClosureMatrix();
    } catch (err) {
      const detailEl = document.getElementById('closureSummaryDetail');
      const pillEl = document.getElementById('closureSummaryPill');
      if (detailEl) detailEl.textContent = `Unable to load beeper-closure.json: ${err}`;
      if (pillEl) {
        pillEl.textContent = 'Closure Matrix Load Error';
        pillEl.className = 'pill bad';
      }
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    void loadBeforeAfter();
    void loadClosureMatrix();
  });
})();
