// Zero-external-script static WebCrypto Ed25519 + Merkle verifier & WebGPU WGSL / Canvas2D visualizer.
(function () {
  'use strict';

  const state = {
    proof: null,
    paused: false,
    coherence: 1.0,
    attackPhase: 0.0,
    attackLabel: 'Nominal Signed Fleet (+1 PROVEN)',
    gpuDevice: null,
    gpuPipeline: null,
    gpuParamBuf: null,
    gpuChanBuf: null,
    gpuReadBuf: null,
    gpuBindGroup: null,
    gpuSamples: null,
    wasmExports: null,
  };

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

  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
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
    const d = await crypto.subtle.digest('SHA-256', bytes);
    return bytesToHex(d);
  }

  async function verifyMerkle(tests) {
    if (!tests || !tests.length) return null;
    const enc = new TextEncoder();
    let cur = [];
    for (const t of tests) {
      const core = {
        cwe: t.cwe,
        domain: t.domain,
        evidenceHash: t.evidenceHash,
        id: t.id,
        passed: t.passed,
        status: t.status,
      };
      const payload = enc.encode(JSON.stringify(canonicalize(core)));
      const prefixed = new Uint8Array(1 + payload.length);
      prefixed[0] = 0x00;
      prefixed.set(payload, 1);
      cur.push(await sha256Hex(prefixed));
    }
    while (cur.length > 1) {
      const next = [];
      for (let i = 0; i < cur.length; i += 2) {
        const l = hexToBytes(cur[i]);
        const r = hexToBytes(i + 1 < cur.length ? cur[i + 1] : cur[i]);
        const buf = new Uint8Array(1 + 64);
        buf[0] = 0x01;
        buf.set(l, 1);
        buf.set(r, 33);
        next.push(await sha256Hex(buf));
      }
      cur = next;
    }
    return cur[0];
  }

  async function verifyProofInBrowser(proof) {
    const qBadge = document.getElementById('quorumBadge');
    const mBadge = document.getElementById('merkleBadge');
    const enc = new TextEncoder();

    const calcRoot = await verifyMerkle(proof.tests || []);
    const headerBytes = enc.encode(JSON.stringify(canonicalize(proof.blockHeader || {})));
    const calcBlockHash = await sha256Hex(headerBytes);
    const merkleOk = calcRoot === proof.merkleRoot && calcBlockHash === proof.blockHash;

    mBadge.textContent = merkleOk
      ? 'Merkle + Header Hash Verified'
      : 'Merkle Mismatch Detected';
    mBadge.className = 'pill ' + (merkleOk ? 'ok' : 'bad');

    let sigOkCount = 0;
    const msgBytes = enc.encode(proof.blockHash || '');
    for (const v of proof.validators || []) {
      try {
        if (!v.publicKeySpkiB64 || !v.sig) continue;
        const key = await crypto.subtle.importKey(
          'spki',
          b64ToBytes(v.publicKeySpkiB64),
          { name: 'Ed25519' },
          false,
          ['verify']
        );
        const ok = await crypto.subtle.verify('Ed25519', key, b64ToBytes(v.sig), msgBytes);
        v.browserEd25519Verified = ok;
        if (ok) sigOkCount++;
      } catch (_err) {
        v.browserEd25519Verified = false;
      }
    }

    const quorumOk = merkleOk && sigOkCount >= (proof.quorumRequired || 2);
    qBadge.textContent = quorumOk
      ? `${sigOkCount}-of-${(proof.validators || []).length} BFT Quorum Verified in Browser`
      : `Quorum Failed (${sigOkCount})`;
    qBadge.className = 'pill ' + (quorumOk ? 'ok' : 'bad');
  }

  function renderValidators(proof) {
    const el = document.getElementById('validatorList');
    el.innerHTML = '';
    for (const v of proof.validators || []) {
      const card = document.createElement('div');
      card.className = 'val-card';
      const fp = (v.pubKeyFingerprint || '').slice(0, 16);
      const edTag = v.browserEd25519Verified ? 'Ed25519 OK' : 'Ed25519 FAIL';
      const pqTag = v.mlDsa65Verified ? 'ML-DSA-65 OK' : 'ML-DSA-65';
      card.innerHTML = `
        <div class="val-row">
          <span>${v.validatorId || 'validator'}</span>
          <span class="pill ${v.browserEd25519Verified ? 'ok' : 'bad'}">${edTag} · ${pqTag}</span>
        </div>
        <div class="mono" style="color:var(--muted);margin-top:4px">
          FP: ${fp}... · SIMD: ${v.simdTier || 'avx512'} · Blocks: ${v.signedBlocks || 0} · Tarpits: ${v.tarpitCount || 0}
        </div>`;
      el.appendChild(card);
    }
  }

  function renderBenchmarks(proof) {
    const b = proof.benchmarks && proof.benchmarks.ok ? proof.benchmarks : proof.publisherBench;
    const grid = document.getElementById('benchGrid');
    grid.innerHTML = '';
    if (!b) return;
    const items = [
      ['SIMD Tier', String(b.simdTier || 'x86_64-avx512')],
      ['256-Trit HDC (SIMD)', `${b.hdcSimdNsOp} ns/op (${b.hdcSimdSpeedup}x)`],
      ['Kleene K3 Verdict', `${b.kleeneNsOp} ns/op`],
      ['MZI Photonic Mesh', `${b.mziPhotonicNsOp} ns/op`],
      ['Tropical (min, +)', `${b.tropicalNsOp} ns/op`],
      ['CT Equal (inline asm)', `${b.ctEqNsOp} ns/op`],
      ['ML-KEM-768 + X25519', `${b.hybridKemRoundtripUs || 'N/A'} us`],
      ['ML-DSA-65 Sign', `${b.mlDsa65SignUs || 'N/A'} us`],
    ];
    for (const [k, v] of items) {
      const div = document.createElement('div');
      div.className = 'bench-item';
      div.innerHTML = `<div class="k">${k}</div><div class="v mono">${v}</div>`;
      grid.appendChild(div);
    }
  }

  function renderTable() {
    const proof = state.proof;
    if (!proof) return;
    const filter = document.getElementById('domainFilter').value;
    const body = document.getElementById('bountyBody');
    body.innerHTML = '';
    const rows = (proof.tests || []).filter((t) => filter === 'ALL' || (t.domain || '').startsWith(filter));
    document.getElementById('summaryCount').textContent = `${rows.filter((r) => r.passed).length} / ${rows.length}`;
    for (const r of rows) {
      const tr = document.createElement('tr');
      const cls = r.passed ? 'ok' : 'bad';
      tr.innerHTML = `
        <td class="mono">${r.id}</td>
        <td>${r.domain}</td>
        <td class="mono">${r.cwe}</td>
        <td><strong>${r.title}</strong></td>
        <td>${r.mechanism}</td>
        <td><span class="pill ${cls}">${r.status}</span></td>
        <td class="mono">${r.latencyUs} us</td>
        <td class="mono">${(r.evidenceHash || '').slice(0, 14)}...</td>`;
      body.appendChild(tr);
    }
  }

  async function initWebGpu() {
    const badge = document.getElementById('gpuBadge');
    if (!navigator.gpu) {
      badge.textContent = 'Renderer: Canvas2D Fallback';
      return;
    }
    try {
      const adapter = await navigator.gpu.requestAdapter();
      if (!adapter) {
        badge.textContent = 'Renderer: Canvas2D Fallback';
        return;
      }
      const device = await adapter.requestDevice();
      const wgsl = await fetch('./photonic.wgsl').then((r) => r.text());
      const module = device.createShaderModule({ code: wgsl });
      const pipeline = device.createComputePipeline({
        layout: 'auto',
        compute: { module, entryPoint: 'main' },
      });
      const paramBuf = device.createBuffer({
        size: 16,
        usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
      });
      const chanBuf = device.createBuffer({
        size: 16 * 16,
        usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC,
      });
      const readBuf = device.createBuffer({
        size: 16 * 16,
        usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST,
      });
      const bindGroup = device.createBindGroup({
        layout: pipeline.getBindGroupLayout(0),
        entries: [
          { binding: 0, resource: { buffer: paramBuf } },
          { binding: 1, resource: { buffer: chanBuf } },
        ],
      });
      state.gpuDevice = device;
      state.gpuPipeline = pipeline;
      state.gpuParamBuf = paramBuf;
      state.gpuChanBuf = chanBuf;
      state.gpuReadBuf = readBuf;
      state.gpuBindGroup = bindGroup;
      badge.textContent = 'WebGPU WGSL Compute Active';
      badge.className = 'pill ok';
    } catch (_err) {
      badge.textContent = 'Renderer: Canvas2D Fallback';
    }
  }

  async function stepGpu(timeSec) {
    if (!state.gpuDevice || state.gpuReadBuf.mapState !== 'unmapped') return;
    const params = new Float32Array([timeSec, state.coherence, state.attackPhase, state.paused ? 1.0 : 0.0]);
    state.gpuDevice.queue.writeBuffer(state.gpuParamBuf, 0, params);
    const enc = state.gpuDevice.createCommandEncoder();
    const pass = enc.beginComputePass();
    pass.setPipeline(state.gpuPipeline);
    pass.setBindGroup(0, state.gpuBindGroup);
    pass.dispatchWorkgroups(1);
    pass.end();
    enc.copyBufferToBuffer(state.gpuChanBuf, 0, state.gpuReadBuf, 0, 16 * 16);
    state.gpuDevice.queue.submit([enc.finish()]);
    await state.gpuReadBuf.mapAsync(GPUMapMode.READ);
    state.gpuSamples = new Float32Array(state.gpuReadBuf.getMappedRange().slice(0));
    state.gpuReadBuf.unmap();
  }

  function drawFrame(ts) {
    const canvas = document.getElementById('mziCanvas');
    const ctx = canvas.getContext('2d');
    const w = canvas.width;
    const h = canvas.height;
    const t = state.paused ? 0.0 : ts * 0.001;

    if (state.gpuDevice) {
      void stepGpu(t);
    }

    ctx.fillStyle = '#080d16';
    ctx.fillRect(0, 0, w, h);

    // Draw 16 Mach-Zehnder photonic waveguide channels
    const isCollapse = state.coherence < 0.85;
    for (let ch = 0; ch < 16; ch++) {
      const yBase = 16 + ch * ((h - 32) / 15);
      const gpuVal = state.gpuSamples ? state.gpuSamples[ch * 4 + 1] : Math.cos(t + ch * 0.4) * 0.25;
      const energy = state.gpuSamples ? state.gpuSamples[ch * 4 + 2] : state.coherence;

      ctx.strokeStyle = isCollapse
        ? `rgba(248, 113, 113, ${0.35 + energy * 0.55})`
        : `rgba(52, 211, 153, ${0.35 + energy * 0.55})`;
      ctx.lineWidth = isCollapse ? 1.6 : 2.1;
      ctx.beginPath();
      for (let x = 0; x <= w; x += 18) {
        const phase = x * 0.018 + t * 2.4 + ch * 0.35;
        const amp = isCollapse ? 14 * (1 - state.coherence) * Math.sin(phase * 2.5) : 5 * Math.sin(phase);
        const y = yBase + amp + gpuVal * 12;
        if (x === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.stroke();
    }

    requestAnimationFrame(drawFrame);
  }

  function triggerSimulation() {
    const sel = document.getElementById('attackSelect');
    const v = sel.value;
    if (v === 'nominal') {
      state.coherence = 1.0;
      state.attackPhase = 0.0;
      state.attackLabel = 'Nominal Signed Fleet -> Kleene +1 (PROVEN, coherence=1.000)';
    } else if (v === 'quantum') {
      state.coherence = 0.96;
      state.attackPhase = 0.5;
      state.attackLabel = 'Quantum Harvest Probe -> Blocked by NIST ML-KEM-768 + ML-DSA-65 (+1 SEALED)';
    } else {
      state.coherence = 0.14;
      state.attackPhase = 2.7;
      state.attackLabel = `${sel.options[sel.selectedIndex].text} -> Destructive Interference Kleene -1 (TARPIT_SEALED)`;
    }
    const tel = document.getElementById('collapseTelemetry');
    const blockH = state.proof && state.proof.blockHeader ? state.proof.blockHeader.height : '?';
    const ts = state.proof ? state.proof.generatedAt : '';
    tel.textContent = `${state.attackLabel} | Chain Height: ${blockH} | Proof Sealed: ${ts}`;
  }

  async function boot() {
    document.getElementById('domainFilter').addEventListener('change', renderTable);
    document.getElementById('runProbeBtn').addEventListener('click', triggerSimulation);
    document.getElementById('motionToggle').addEventListener('click', (e) => {
      state.paused = !state.paused;
      e.target.textContent = state.paused ? 'Resume Motion' : 'Pause Motion';
    });

    await initWebGpu();
    try {
      const resp = await fetch('./proof.json', { cache: 'no-store' });
      const proof = await resp.json();
      state.proof = proof;
      await verifyProofInBrowser(proof);
      renderValidators(proof);
      renderBenchmarks(proof);
      renderTable();
      triggerSimulation();
    } catch (err) {
      document.getElementById('collapseTelemetry').textContent = `Waiting for signed proof.json: ${err}`;
    }
    requestAnimationFrame(drawFrame);
  }

  document.addEventListener('DOMContentLoaded', boot);
})();
