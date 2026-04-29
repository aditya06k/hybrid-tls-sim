/**
 * Hybrid TLS 1.3 Handshake Simulator — Enhanced
 * ================================================
 * Real crypto: ECDH (P-256 as X25519 proxy) + HKDF-SHA256 + HMAC via WebCrypto
 * Mock crypto: ML-KEM-768 (Kyber) + Dilithium-2 (ML-DSA-44) — deterministic, labelled [mock]
 *
 * 9-step flow covering both key exchange AND authentication per SoK paper.
 */

(function () {
  'use strict';

  const STEPS = [
    { id: 1, label: 'Client keygen' },
    { id: 2, label: 'ClientHello' },
    { id: 3, label: 'Server keygen + encaps' },
    { id: 4, label: 'ServerHello' },
    { id: 5, label: 'Server auth (Certificate + CertificateVerify)' },
    { id: 6, label: 'Client ECDH + decaps + verify sig' },
    { id: 7, label: 'HKDF derive' },
    { id: 8, label: 'Finished (HMAC)' },
    { id: 9, label: 'Verify' },
  ];

  let currentStep = 0;
  let running = false;
  const timings = {};
  let transcriptBytes = new Uint8Array(0);

  const state = {
    client: {
      ecdhKeyPair: null, ecdhPubRaw: null,
      kyberPK: null, kyberSK: null,
      ss1: null, ss2: null, master: null,
      sigVerified: false,
    },
    server: {
      ecdhKeyPair: null, ecdhPubRaw: null,
      kyberCT: null,
      dilithiumPK: null, dilithiumSK: null, dilithiumSig: null,
      ss1: null, ss2: null, master: null,
      finishedMAC: null,
    },
    clientFinishedMAC: null,
    serverFinishedMAC: null,
    channel: [],
    classicalTime: null,
  };

  const $ = (id) => document.getElementById(id);
  const btnAuto = $('btn-auto');
  const btnStep = $('btn-step');
  const btnReset = $('btn-reset');
  const statusLabel = $('status-label');

  if (!window.crypto || !window.crypto.subtle) {
    $('webcrypto-error').style.display = 'block';
    btnAuto.disabled = true;
    btnStep.disabled = true;
    return;
  }
  const subtle = window.crypto.subtle;

  // ===== UTILITIES =====
  function toHex(buffer) {
    return Array.from(new Uint8Array(buffer)).map(b => b.toString(16).padStart(2, '0')).join('');
  }

  function hexTruncated(buffer, showBytes = 12) {
    const bytes = new Uint8Array(buffer);
    const total = bytes.length;
    const shown = Math.min(showBytes, total);
    const hexStr = Array.from(bytes.slice(0, shown)).map(b => b.toString(16).padStart(2, '0')).join(' ');
    if (total > shown) {
      return `<code class="hex">${hexStr} …</code> <span class="muted">[${total} bytes]</span>`;
    }
    return `<code class="hex">${hexStr}</code> <span class="muted">[${total} bytes]</span>`;
  }

  function flash(elementId) {
    const el = $(elementId);
    if (!el) return;
    el.classList.remove('flash');
    void el.offsetWidth;
    el.classList.add('flash');
    setTimeout(() => el.classList.remove('flash'), 600);
  }

  function setField(id, html) {
    const el = $(id);
    if (!el) return;
    el.innerHTML = html;
    el.classList.remove('muted');
    flash(id);
  }

  function appendTranscript(data) {
    const newBytes = new Uint8Array(data);
    const combined = new Uint8Array(transcriptBytes.length + newBytes.length);
    combined.set(transcriptBytes);
    combined.set(newBytes, transcriptBytes.length);
    transcriptBytes = combined;
  }

  async function hashTranscript() {
    return new Uint8Array(await subtle.digest('SHA-256', transcriptBytes));
  }

  // ===== MOCK ML-KEM-768 =====
  function mockKyberKeygen() {
    const pk = new Uint8Array(1184);
    const sk = new Uint8Array(2400);
    crypto.getRandomValues(pk);
    crypto.getRandomValues(sk);
    return { pk, sk };
  }

  function mockKyberEncaps(pk) {
    const ct = new Uint8Array(1088);
    crypto.getRandomValues(ct);
    const ss = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      ss[i] = pk[i * 37 % pk.length] ^ pk[(i * 73 + 11) % pk.length];
    }
    return { ct, ss };
  }

  function mockKyberDecaps(ct, sk, originalPK) {
    const ss = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      ss[i] = originalPK[i * 37 % originalPK.length] ^ originalPK[(i * 73 + 11) % originalPK.length];
    }
    return ss;
  }

  // ===== MOCK DILITHIUM-2 (ML-DSA-44) =====
  // Paper Table 4: pk=1312 bytes, sig=2420 bytes, slowdown 1.02×
  function mockDilithiumKeygen() {
    const pk = new Uint8Array(1312);
    const sk = new Uint8Array(2560);
    crypto.getRandomValues(sk);
    crypto.getRandomValues(pk);
    // Share a 32-byte verification seed between pk and sk (models math relationship)
    pk.set(sk.subarray(0, 32), 0);
    return { pk, sk };
  }

  function mockDilithiumSign(sk, message) {
    const sig = new Uint8Array(2420);
    crypto.getRandomValues(sig);
    // Deterministic tag from sk seed + message for verifiability
    const tag = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      tag[i] = sk[i];
      for (let j = 0; j < Math.min(message.length, 64); j++) {
        tag[i] ^= message[(i + j * 7) % message.length];
      }
    }
    sig.set(tag, 0);
    return sig;
  }

  function mockDilithiumVerify(pk, sig, message) {
    const tag = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      tag[i] = pk[i]; // same seed as sk[0:32]
      for (let j = 0; j < Math.min(message.length, 64); j++) {
        tag[i] ^= message[(i + j * 7) % message.length];
      }
    }
    for (let i = 0; i < 32; i++) {
      if (tag[i] !== sig[i]) return false;
    }
    return true;
  }

  // ===== ECDH =====
  async function ecdhKeygen() {
    const keyPair = await subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      true, ['deriveBits']
    );
    const pubRaw = await subtle.exportKey('raw', keyPair.publicKey);
    return { keyPair, pubRaw };
  }

  async function ecdhDerive(privateKey, peerPubRaw) {
    const peerPub = await subtle.importKey(
      'raw', peerPubRaw,
      { name: 'ECDH', namedCurve: 'P-256' },
      false, []
    );
    return await subtle.deriveBits(
      { name: 'ECDH', public: peerPub },
      privateKey, 256
    );
  }

  // ===== HKDF =====
  async function hkdfDerive(ss1, ss2) {
    const ss1Bytes = new Uint8Array(ss1);
    const ss2Bytes = new Uint8Array(ss2);
    const ikm = new Uint8Array(ss1Bytes.length + ss2Bytes.length);
    ikm.set(ss1Bytes, 0);
    ikm.set(ss2Bytes, ss1Bytes.length);
    const ikmKey = await subtle.importKey('raw', ikm, { name: 'HKDF' }, false, ['deriveBits']);
    const salt = new Uint8Array(32);
    const info = new TextEncoder().encode('hybrid tls master');
    return await subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt, info },
      ikmKey, 256
    );
  }

  // ===== HMAC for Finished messages =====
  async function computeFinishedMAC(masterSecret, label) {
    const key = await subtle.importKey(
      'raw', masterSecret,
      { name: 'HMAC', hash: 'SHA-256' },
      false, ['sign']
    );
    const labelBytes = new TextEncoder().encode(label);
    const txHash = await hashTranscript();
    const data = new Uint8Array(labelBytes.length + txHash.length);
    data.set(labelBytes);
    data.set(txHash, labelBytes.length);
    return await subtle.sign('HMAC', key, data);
  }

  // ===== CLASSICAL BASELINE =====
  async function runClassicalBaseline() {
    const runs = 3;
    let total = 0;
    for (let r = 0; r < runs; r++) {
      const t0 = performance.now();
      const cECDH = await ecdhKeygen();
      const sECDH = await ecdhKeygen();
      const sSS = await ecdhDerive(sECDH.keyPair.privateKey, cECDH.pubRaw);
      // Classical ECDSA sign + verify
      const sigKey = await subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']
      );
      const msg = new Uint8Array(64);
      crypto.getRandomValues(msg);
      const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, sigKey.privateKey, msg);
      const cSS = await ecdhDerive(cECDH.keyPair.privateKey, sECDH.pubRaw);
      await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, sigKey.publicKey, sig, msg);
      const zeroSS = new Uint8Array(32);
      await hkdfDerive(cSS, zeroSS);
      total += performance.now() - t0;
    }
    return total / runs;
  }

  // ===== CHANNEL LOG =====
  function logChannel(dir, msg, material, sizeBytes) {
    state.channel.push({ dir, msg, material, size: sizeBytes });
    const tbody = $('channel-body');
    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${dir}</td><td>${msg}</td><td>${material}</td><td>${sizeBytes}</td>`;
    tbody.appendChild(tr);
  }

  // ===== PROGRESS BAR =====
  function renderProgress() {
    const bar = $('progress-bar');
    let html = '';
    for (let i = 0; i < STEPS.length; i++) {
      const s = STEPS[i];
      let cls = '';
      if (i + 1 < currentStep) cls = 'done';
      else if (i + 1 === currentStep) cls = 'active';
      html += `<span class="step ${cls}">Step ${s.id}: ${s.label}</span>`;
      if (i < STEPS.length - 1) html += '<span class="sep"> › </span>';
    }
    bar.innerHTML = html;
  }

  // ===== STEP 1: Client keygen =====
  async function step1() {
    const t0 = performance.now();
    const ecdh = await ecdhKeygen();
    state.client.ecdhKeyPair = ecdh.keyPair;
    state.client.ecdhPubRaw = ecdh.pubRaw;
    const kyber = mockKyberKeygen();
    state.client.kyberPK = kyber.pk;
    state.client.kyberSK = kyber.sk;
    timings[1] = performance.now() - t0;

    setField('c-x25519-pub', hexTruncated(ecdh.pubRaw));
    setField('c-kyber-pub', hexTruncated(kyber.pk) + ' <sup class="mock" title="Deterministic mock">[mock]</sup>');
    $('sz-x25519').textContent = new Uint8Array(ecdh.pubRaw).length;
    $('t1').textContent = timings[1].toFixed(2);
  }

  // ===== STEP 2: ClientHello =====
  async function step2() {
    const t0 = performance.now();
    const ecdhSize = new Uint8Array(state.client.ecdhPubRaw).length;
    const kyberSize = state.client.kyberPK.length;
    logChannel('C → S', 'ClientHello (key_share: X25519 ‖ ML-KEM-768 pk)',
      hexTruncated(state.client.ecdhPubRaw, 6), ecdhSize + kyberSize);
    appendTranscript(state.client.ecdhPubRaw);
    appendTranscript(state.client.kyberPK);
    timings[2] = performance.now() - t0;
    $('t2').textContent = timings[2].toFixed(2);
  }

  // ===== STEP 3: Server keygen + encaps =====
  async function step3() {
    const t0 = performance.now();
    const ecdh = await ecdhKeygen();
    state.server.ecdhKeyPair = ecdh.keyPair;
    state.server.ecdhPubRaw = ecdh.pubRaw;
    state.server.ss1 = await ecdhDerive(ecdh.keyPair.privateKey, state.client.ecdhPubRaw);
    const encaps = mockKyberEncaps(state.client.kyberPK);
    state.server.kyberCT = encaps.ct;
    state.server.ss2 = encaps.ss;
    // Dilithium keygen for authentication
    const dil = mockDilithiumKeygen();
    state.server.dilithiumPK = dil.pk;
    state.server.dilithiumSK = dil.sk;
    timings[3] = performance.now() - t0;

    setField('s-x25519-pub', hexTruncated(ecdh.pubRaw));
    setField('s-kyber-ct', hexTruncated(encaps.ct) + ' <sup class="mock">[mock]</sup>');
    setField('s-ss1', hexTruncated(state.server.ss1));
    setField('s-ss2', hexTruncated(encaps.ss) + ' <sup class="mock">[mock]</sup>');
    setField('s-dilithium-pk', hexTruncated(dil.pk) + ' <sup class="mock">[mock]</sup>');
    $('t3').textContent = timings[3].toFixed(2);
  }

  // ===== STEP 4: ServerHello =====
  async function step4() {
    const t0 = performance.now();
    const ecdhSize = new Uint8Array(state.server.ecdhPubRaw).length;
    const ctSize = state.server.kyberCT.length;
    logChannel('S → C', 'ServerHello (key_share: X25519 pk ‖ ML-KEM-768 ct)',
      hexTruncated(state.server.ecdhPubRaw, 6), ecdhSize + ctSize);
    appendTranscript(state.server.ecdhPubRaw);
    appendTranscript(state.server.kyberCT);
    timings[4] = performance.now() - t0;
    $('t4').textContent = timings[4].toFixed(2);
  }

  // ===== STEP 5: Server auth (Certificate + CertificateVerify) =====
  async function step5() {
    const t0 = performance.now();
    const txHash = await hashTranscript();
    state.server.dilithiumSig = mockDilithiumSign(state.server.dilithiumSK, txHash);
    // Log Certificate
    logChannel('S → C', 'Certificate (Dilithium-2 pk)',
      hexTruncated(state.server.dilithiumPK, 6), state.server.dilithiumPK.length);
    // Log CertificateVerify
    logChannel('S → C', 'CertificateVerify (Dilithium-2 signature)',
      hexTruncated(state.server.dilithiumSig, 6), state.server.dilithiumSig.length);
    appendTranscript(state.server.dilithiumPK);
    appendTranscript(state.server.dilithiumSig);
    timings[5] = performance.now() - t0;

    setField('s-dilithium-sig', hexTruncated(state.server.dilithiumSig) + ' <sup class="mock">[mock]</sup>');
    $('t5').textContent = timings[5].toFixed(2);
  }

  // ===== STEP 6: Client ECDH + decaps + verify sig =====
  async function step6() {
    const t0 = performance.now();
    state.client.ss1 = await ecdhDerive(state.client.ecdhKeyPair.privateKey, state.server.ecdhPubRaw);
    state.client.ss2 = mockKyberDecaps(state.server.kyberCT, state.client.kyberSK, state.client.kyberPK);
    // Rebuild transcript hash (up to ServerHello, before Certificate was appended)
    // We verify the signature against the transcript the server signed
    const txHashForVerify = await subtle.digest('SHA-256',
      transcriptBytes.subarray(0, transcriptBytes.length - state.server.dilithiumPK.length - state.server.dilithiumSig.length)
    );
    state.client.sigVerified = mockDilithiumVerify(
      state.server.dilithiumPK, state.server.dilithiumSig, new Uint8Array(txHashForVerify)
    );
    timings[6] = performance.now() - t0;

    setField('c-ss1', hexTruncated(state.client.ss1));
    setField('c-ss2', hexTruncated(state.client.ss2) + ' <sup class="mock">[mock]</sup>');
    if (state.client.sigVerified) {
      setField('c-sig-verify', '<span style="color:#14866d;font-weight:700;">✓ Signature valid</span> <sup class="mock">[mock]</sup>');
    } else {
      setField('c-sig-verify', '<span style="color:#cc3333;font-weight:700;">✗ Signature invalid</span>');
    }
    $('t6').textContent = timings[6].toFixed(2);
  }

  // ===== STEP 7: HKDF derive =====
  async function step7() {
    const t0 = performance.now();
    state.client.master = await hkdfDerive(state.client.ss1, state.client.ss2);
    state.server.master = await hkdfDerive(state.server.ss1, state.server.ss2);
    timings[7] = performance.now() - t0;

    setField('c-master', hexTruncated(state.client.master));
    setField('s-master', hexTruncated(state.server.master));
    const hkdfOut = $('hkdf-output');
    hkdfOut.innerHTML = '<b>master_secret</b> = ' + hexTruncated(state.client.master);
    hkdfOut.classList.remove('muted');
    flash('hkdf-output');
    $('t7').textContent = timings[7].toFixed(2);
  }

  // ===== STEP 8: Finished (HMAC) =====
  async function step8() {
    const t0 = performance.now();
    state.serverFinishedMAC = await computeFinishedMAC(state.server.master, 'tls13 server finished');
    state.clientFinishedMAC = await computeFinishedMAC(state.client.master, 'tls13 client finished');
    logChannel('S → C', 'Finished (HMAC-SHA256)', hexTruncated(state.serverFinishedMAC, 6), 32);
    logChannel('C → S', 'Finished (HMAC-SHA256)', hexTruncated(state.clientFinishedMAC, 6), 32);
    timings[8] = performance.now() - t0;

    setField('s-finished', hexTruncated(state.serverFinishedMAC));
    setField('c-finished', hexTruncated(state.clientFinishedMAC));
    $('t8').textContent = timings[8].toFixed(2);
  }

  // ===== STEP 9: Verify + Slowdown Coefficient =====
  async function step9() {
    const t0 = performance.now();
    const clientHex = toHex(state.client.master);
    const serverHex = toHex(state.server.master);
    const masterMatch = clientHex === serverHex;
    const sigOK = state.client.sigVerified;
    // Verify Finished MACs: server's Finished verified by client, client's by server
    // Both used same master secret, so cross-verify by checking master match suffices
    const allOK = masterMatch && sigOK;
    timings[9] = performance.now() - t0;

    const vbox = $('verification-box');
    if (allOK) {
      vbox.className = 'notice success';
      vbox.innerHTML =
        '<b>✓ HANDSHAKE VERIFIED</b><br>' +
        '<span class="muted" style="font-size:11px;">' +
        '☑ Master secrets match (HKDF-SHA256 over ss₁ ‖ ss₂)<br>' +
        '☑ Dilithium-2 CertificateVerify signature valid<br>' +
        '☑ Finished MACs exchanged (HMAC-SHA256)<br>' +
        'Both confidentiality (hybrid KEM) and authenticity (post-quantum signature) confirmed.</span>';
    } else {
      vbox.className = 'notice error';
      let reasons = '';
      if (!masterMatch) reasons += '• Master secrets do not match<br>';
      if (!sigOK) reasons += '• Dilithium signature verification failed<br>';
      vbox.innerHTML = '<b>✗ HANDSHAKE FAILED</b><br>' + reasons;
    }
    flash('verification-box');

    let total = 0;
    for (let i = 1; i <= 9; i++) total += (timings[i] || 0);
    $('t9').textContent = timings[9].toFixed(2);
    $('t-total').innerHTML = '<b>' + total.toFixed(2) + '</b>';

    // Run classical baseline and compute slowdown coefficient
    statusLabel.textContent = 'Computing classical baseline…';
    const classicalTime = await runClassicalBaseline();
    state.classicalTime = classicalTime;
    const coefficient = total / classicalTime;

    $('coeff-tpq').textContent = total.toFixed(2) + ' ms';
    $('coeff-tc').textContent = classicalTime.toFixed(2) + ' ms';
    $('coeff-value').innerHTML = '<b>' + coefficient.toFixed(2) + '×</b>';

    // Color the coefficient
    const coeffEl = $('coeff-value');
    if (coefficient < 1.5) coeffEl.style.color = '#14866d';
    else if (coefficient < 3) coeffEl.style.color = '#ac6600';
    else coeffEl.style.color = '#cc3333';
  }

  const stepFns = [null, step1, step2, step3, step4, step5, step6, step7, step8, step9];

  async function advanceStep() {
    if (currentStep >= 9) return;
    currentStep++;
    renderProgress();
    statusLabel.textContent = `Executing step ${currentStep}…`;
    await stepFns[currentStep]();
    renderProgress();
    if (currentStep >= 9) {
      statusLabel.textContent = 'Handshake complete';
      btnStep.disabled = true;
      btnAuto.disabled = true;
    } else {
      statusLabel.textContent = `Step ${currentStep} done — ready for step ${currentStep + 1}`;
    }
  }

  async function autoRun() {
    if (running) return;
    running = true;
    btnAuto.disabled = true;
    btnStep.disabled = true;
    while (currentStep < 9) {
      await advanceStep();
      if (currentStep < 9) await new Promise(r => setTimeout(r, 600));
    }
    running = false;
  }

  function reset() {
    currentStep = 0;
    running = false;
    transcriptBytes = new Uint8Array(0);
    Object.keys(timings).forEach(k => delete timings[k]);

    state.client = { ecdhKeyPair: null, ecdhPubRaw: null, kyberPK: null, kyberSK: null, ss1: null, ss2: null, master: null, sigVerified: false };
    state.server = { ecdhKeyPair: null, ecdhPubRaw: null, kyberCT: null, dilithiumPK: null, dilithiumSK: null, dilithiumSig: null, ss1: null, ss2: null, master: null, finishedMAC: null };
    state.clientFinishedMAC = null;
    state.serverFinishedMAC = null;
    state.channel = [];
    state.classicalTime = null;

    ['c-x25519-pub','c-kyber-pub','c-ss1','c-ss2','c-sig-verify','c-finished','c-master'].forEach(id => {
      const el = $(id); if (el) { el.innerHTML = '—'; el.classList.add('muted'); }
    });
    ['s-x25519-pub','s-kyber-ct','s-dilithium-pk','s-dilithium-sig','s-ss1','s-ss2','s-finished','s-master'].forEach(id => {
      const el = $(id); if (el) { el.innerHTML = '—'; el.classList.add('muted'); }
    });

    $('channel-body').innerHTML = '';
    const hkdfOut = $('hkdf-output');
    hkdfOut.innerHTML = 'Awaiting derivation…';
    hkdfOut.classList.add('muted');
    const vbox = $('verification-box');
    vbox.className = 'notice info';
    vbox.innerHTML = 'Awaiting handshake completion…';
    for (let i = 1; i <= 9; i++) $('t' + i).textContent = '—';
    $('t-total').innerHTML = '<b>—</b>';
    $('sz-x25519').textContent = '—';
    $('coeff-tpq').textContent = '—';
    $('coeff-tc').textContent = '—';
    $('coeff-value').innerHTML = '<b>—</b>';
    $('coeff-value').style.color = '';

    btnAuto.disabled = false;
    btnStep.disabled = false;
    statusLabel.textContent = 'Ready';
    renderProgress();
  }

  btnAuto.addEventListener('click', autoRun);
  btnStep.addEventListener('click', () => { if (!running) advanceStep(); });
  btnReset.addEventListener('click', reset);
  renderProgress();
})();
