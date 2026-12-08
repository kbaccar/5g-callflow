/* ===== Core: field trees, NAS / NGAP / XnAP / PFCP / HTTP2 encoders, PCAP + ZIP writers ===== */
"use strict";
const CF = (function () {
  // ---------- field tree helpers ----------
  // leaf: {n,v,b:[bytes],c?:[info nodes]}   group: {n,v,c:[nodes]} (bytes = concat children)   info: {n,v}
  const L = (n, b, v, c) => ({ n, v: v === undefined ? "" : String(v), b: Array.from(b), c });
  const G = (n, c, v) => ({ n, v: v === undefined ? "" : String(v), c: c.filter(Boolean) });
  const I = (n, v) => ({ n, v: v === undefined ? "" : String(v), info: true });
  function bytesOf(node) {
    if (node.info) return [];
    if (node.b) return node.b;
    const out = [];
    for (const ch of node.c) for (const x of bytesOf(ch)) out.push(x);
    return out;
  }
  function layout(node, off) {
    node._o = off;
    if (node.info) { node._l = 0; return 0; }
    if (node.b) { node._l = node.b.length; if (node.c) node.c.forEach((ch) => { ch._o = off; ch._l = node.b.length; }); return node._l; }
    let p = off;
    for (const ch of node.c) p += layout(ch, p);
    node._l = p - off;
    return node._l;
  }
  const hex = (a) => Array.from(a).map((x) => x.toString(16).padStart(2, "0")).join(" ");
  const u16 = (n) => [(n >> 8) & 255, n & 255];
  const u24 = (n) => [(n >> 16) & 255, (n >> 8) & 255, n & 255];
  const u32 = (n) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
  const str = (s) => Array.from(new TextEncoder().encode(s));
  function prng(seed) { let s = seed >>> 0 || 1; return (n) => { const o = []; for (let i = 0; i < n; i++) { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; o.push(s & 255); } return o; }; }
  const rnd = prng(0x5a17c0de);

  // ---------- identities used across all flows ----------
  const ID = {
    mcc: "001", mnc: "01",
    plmn: [0x00, 0xf1, 0x10],
    tac: [0x00, 0x00, 0x01], tac2: [0x00, 0x00, 0x02], tac3: [0x00, 0x00, 0x03],
    nci: 0x000000101, nci2: 0x000000202,
    supi: "imsi-001010000000001", msin: "0000000001",
    imei: "356938035643809", imeisv: "3569380356438091",
    amfRegion: 0x01, amfSet: 0x001, amfPtr: 0x01, tmsi: 0xc0ffee01,
    ranId: 1, ranIdT: 7, amfId: 0x100, xnS: 21, xnT: 34,
    upfIp: [10, 20, 0, 3], gnbIp: [10, 10, 0, 11], gnbTIp: [10, 10, 0, 12], ueIp: [10, 45, 0, 2],
    ulTeid: 0x00000001, dlTeid: 0x00000002, dlTeidT: 0x00000003,
    snn: "5G:mnc001.mcc001.3gppnetwork.org", dnn: "internet", sc: "+33600000001", msisdn: "+33612345678", peer: "+33698765432",
  };
  const plmnTxt = "MCC 001 / MNC 01";

  // ---------- bit writer for APER ----------
  class BW {
    constructor() { this.a = []; this.bit = 0; }
    bits(v, n) { for (let i = n - 1; i >= 0; i--) { if (this.bit === 0) this.a.push(0); if (Math.floor(v / 2 ** i) % 2) this.a[this.a.length - 1] |= 0x80 >> this.bit; this.bit = (this.bit + 1) % 8; } return this; }
    align() { this.bit = 0; return this; }
    oct(arr) { this.align(); for (const x of arr) this.a.push(x); return this; }
    out() { return this.a; }
  }
  const lenDet = (n) => (n < 128 ? [n] : [0x80 | (n >> 8), n & 255]);
  function minOct(v) { let n = 1; while (v >= 2 ** (8 * n)) n++; return n; }
  function intBytes(v, n) { const o = []; for (let i = n - 1; i >= 0; i--) o.push(Math.floor(v / 2 ** (8 * i)) % 256); return o; }
  // constrained whole number with range > 64K (APER): length in lb bits, then octets
  function bigInt(v, lenBits) { const n = minOct(v); return new BW().bits(n - 1, lenBits).oct(intBytes(v, n)).out(); }

  // ---------- BCD / GSM7 ----------
  function bcd(digits, pad = 0xf) { const d = digits.replace(/[^0-9]/g, "").split("").map(Number); const o = []; for (let i = 0; i < d.length; i += 2) o.push(((i + 1 < d.length ? d[i + 1] : pad) << 4) | d[i]); return o; }
  function gsm7(text) {
    const sept = Array.from(text).map((c) => { const k = c.charCodeAt(0); return c === "@" ? 0 : (k < 128 ? k : 0x3f); });
    const out = []; let acc = 0, bits = 0;
    for (const s of sept) { acc |= s << bits; bits += 7; while (bits >= 8) { out.push(acc & 255); acc >>= 8; bits -= 8; } }
    if (bits > 0) out.push(acc & 255);
    return { bytes: out, septets: sept.length };
  }

  // =================================================================
  // NAS 5GS (TS 24.501)
  // =================================================================
  const MT = { 0x41: "Registration request", 0x42: "Registration accept", 0x43: "Registration complete", 0x44: "Registration reject", 0x4c: "Service request", 0x4e: "Service accept", 0x56: "Authentication request", 0x57: "Authentication response", 0x5b: "Identity request", 0x5c: "Identity response", 0x5d: "Security mode command", 0x5e: "Security mode complete", 0x67: "UL NAS transport", 0x68: "DL NAS transport", 0x54: "Configuration update command", 0x55: "Configuration update complete", 0xc1: "PDU session establishment request", 0xc2: "PDU session establishment accept" };
  const SHT = ["Plain 5GS NAS message", "Integrity protected", "Integrity protected and ciphered", "Integrity protected with new 5G NAS security context", "Integrity protected and ciphered with new 5G NAS security context"];
  const mmHdr = (t) => [L("Extended protocol discriminator", [0x7e], "5G mobility management messages (0x7e)"), L("Security header type", [0x00], "Plain NAS message, not security protected"), L("Message type", [t], `${MT[t]} (0x${t.toString(16)})`)];
  const smHdr = (t, psi = 1, pti = 1) => [L("Extended protocol discriminator", [0x2e], "5G session management messages (0x2e)"), L("PDU session identity", [psi], psi), L("Procedure transaction identity", [pti], pti), L("Message type", [t], `${MT[t]} (0x${t.toString(16)})`)];
  let nasSqn = 0;
  function protect(sht, inner, label) {
    const sqn = nasSqn++ & 255;
    const mac = rnd(4);
    return G(label || `NAS (${SHT[sht]})`, [L("Extended protocol discriminator", [0x7e], "5GMM"), L("Security header type", [sht], SHT[sht]), L("Message authentication code", mac, "0x" + hex(mac).replace(/ /g, ""), [I("Note", "Illustrative value, not computed with a real NAS key")]), L("Sequence number", [sqn], sqn), inner]);
  }
  function suciProfileA() {
    const eph = rnd(32), ct = rnd(5), mac = rnd(8);
    const body = [0x01, ...ID.plmn, 0xf0, 0xff, 0x01, 0x01, ...eph, ...ct, ...mac];
    return G("5GS mobile identity", [L("Length", u16(body.length), body.length), L("Type / SUPI format", [0x01], "SUCI, SUPI format IMSI"), L("PLMN", ID.plmn, plmnTxt), L("Routing indicator", [0xf0, 0xff], "0"), L("Protection scheme", [0x01], "ECIES Profile A"), L("Home network public key id", [0x01], 1), L("Scheme output", [...eph, ...ct, ...mac], "ECC ephemeral public key (32 B) + ciphertext MSIN (5 B) + MAC tag (8 B)", [I("Ephemeral public key", hex(eph)), I("Ciphertext", hex(ct)), I("MAC tag", hex(mac))])]);
  }
  function suciNull() {
    const msin = bcd(ID.msin);
    const body = [0x01, ...ID.plmn, 0xf0, 0xff, 0x00, 0x00, ...msin];
    return G("5GS mobile identity", [L("Length", u16(body.length), body.length), L("Type / SUPI format", [0x01], "SUCI, SUPI format IMSI"), L("PLMN", ID.plmn, plmnTxt), L("Routing indicator", [0xf0, 0xff], "0"), L("Protection scheme", [0x00], "Null scheme (MSIN sent in clear)"), L("Home network public key id", [0x00], 0), L("MSIN", msin, ID.msin)]);
  }
  function imeiId(withLenE = true, iei) {
    const d = ID.imei.split("").map(Number);
    const first = (d[0] << 4) | 0x08 | 0x03; // odd digits, type IMEI
    const rest = bcd(ID.imei.slice(1));
    const v = [first, ...rest];
    return G("5GS mobile identity", [iei ? L("IEI", [iei]) : null, withLenE ? L("Length", u16(v.length), v.length) : L("Length", [v.length], v.length), L("Identity", v, `IMEI ${ID.imei}`, [I("Type of identity", "IMEI (3)"), I("Odd/even", "odd number of digits")])]);
  }
  function gutiIe(iei = 0x77) {
    const v = [0xf2, ...ID.plmn, ID.amfRegion, ...u16((ID.amfSet << 6) | ID.amfPtr), ...u32(ID.tmsi)];
    return G("5G-GUTI", [L("IEI", [iei], "0x77"), L("Length", u16(v.length), v.length), L("Type", [0xf2], "5G-GUTI"), L("PLMN", ID.plmn, plmnTxt), L("AMF Region ID", [ID.amfRegion], ID.amfRegion), L("AMF Set ID / Pointer", u16((ID.amfSet << 6) | ID.amfPtr), `set ${ID.amfSet}, pointer ${ID.amfPtr}`), L("5G-TMSI", u32(ID.tmsi), "0x" + ID.tmsi.toString(16))]);
  }
  const ueSecCap = () => G("UE security capability", [L("IEI", [0x2e]), L("Length", [4], 4), L("5G-EA", [0xf0], "5G-EA0, 128-5G-EA1, 128-5G-EA2, 128-5G-EA3"), L("5G-IA", [0xf0], "5G-IA0, 128-5G-IA1, 128-5G-IA2, 128-5G-IA3"), L("EEA", [0xf0], "EEA0-3"), L("EIA", [0xf0], "EIA0-3")]);
  const nssai = (iei = 0x2f) => G(iei === 0x2f ? "Requested NSSAI" : "Allowed NSSAI", [L("IEI", [iei]), L("Length", [2], 2), L("S-NSSAI", [0x01, 0x01], "SST 1 (eMBB)")]);

  function regRequest(kind = "initial", opts = {}) {
    const typeVal = { initial: 1, mobility: 2, periodic: 3, emergency: 4 }[kind];
    const regTypeByte = (opts.ngksi === undefined ? 0x70 : opts.ngksi << 4) | 0x08 | typeVal;
    const ident = opts.identity === "imei" ? imeiId() : opts.identity === "suci-null" ? suciNull() : opts.identity === "guti" ? (() => { const g = gutiIe(); g.c.shift(); return g; })() : suciProfileA();
    const kinds = { 1: "initial registration", 2: "mobility registration updating", 3: "periodic registration updating", 4: "emergency registration" };
    return G("5GMM: Registration request", [...mmHdr(0x41), L("5GS registration type + ngKSI", [regTypeByte], `${kinds[typeVal]}, FOR=1, ngKSI=${regTypeByte >> 4 === 7 ? "7 (no key available)" : regTypeByte >> 4}`), ident, kind === "emergency" ? null : nssai(0x2f), ueSecCap(), opts.sms ? G("5GS update type", [L("IEI", [0x53]), L("Length", [1], 1), L("Value", [0x01], "SMS over NAS requested")]) : null, opts.lastTai ? G("Last visited registered TAI", [L("IEI", [0x52]), L("TAI", [...ID.plmn, ...ID.tac], "TAC 0x000001")]) : null]);
  }
  function regAccept(opts = {}) {
    const res = opts.emergency ? 0x21 : opts.sms ? 0x09 : 0x01;
    const taiList = (opts.tacs || [ID.tac]);
    const taiBody = [((taiList.length - 1) & 0x1f), ...ID.plmn, ...taiList.flat()];
    return G("5GMM: Registration accept", [...mmHdr(0x42), G("5GS registration result", [L("Length", [1], 1), L("Value", [res], (opts.emergency ? "Emergency registered, " : "") + (opts.sms ? "SMS over NAS allowed, " : "") + "3GPP access")]), opts.emergency ? null : gutiIe(),
      G("TAI list", [L("IEI", [0x54]), L("Length", [taiBody.length], taiBody.length), L("Partial TAI list (type 00)", taiBody, taiList.map((t) => "TAC 0x" + hex(t).replace(/ /g, "")).join(", "))]),
      opts.emergency ? null : nssai(0x15),
      G("T3512 value", [L("IEI", [0x5e]), L("Length", [1], 1), L("Value", [opts.t3512 || 0x06], opts.t3512 ? "extended (satellite)" : "60 minutes")]),
      opts.ntnTimers ? I("NTN note", "Rel-17: UE applies extended NAS timer values when registered over satellite NR (TS 24.501 §4.2.x) [guess on exact clause]") : null]);
  }
  const regComplete = () => G("5GMM: Registration complete", [...mmHdr(0x43)]);
  const regReject = (cause) => G("5GMM: Registration reject", [...mmHdr(0x44), L("5GMM cause", [cause], cause === 78 ? "#78 PLMN not allowed to operate at the present UE location" : cause)]);
  function authRequest() {
    const rand = rnd(16), autn = rnd(16);
    return G("5GMM: Authentication request", [...mmHdr(0x56), L("ngKSI + spare", [0x00], "ngKSI 0 (native)"), G("ABBA", [L("Length", [2], 2), L("Value", [0x00, 0x00], "0x0000")]), G("Authentication parameter RAND", [L("IEI", [0x21]), L("RAND", rand, hex(rand).replace(/ /g, ""))]), G("Authentication parameter AUTN", [L("IEI", [0x20]), L("Length", [16], 16), L("AUTN", autn, "SQN⊕AK | AMF | MAC")])]);
  }
  function authResponse() { const r = rnd(16); return G("5GMM: Authentication response", [...mmHdr(0x57), G("Authentication response parameter", [L("IEI", [0x2d]), L("Length", [16], 16), L("RES*", r, hex(r).replace(/ /g, ""))])]); }
  function smc(nullAlg = false) {
    const inner = G("5GMM: Security mode command", [...mmHdr(0x5d), L("Selected NAS security algorithms", [nullAlg ? 0x00 : 0x02], nullAlg ? "5G-EA0 (null ciphering), 5G-IA0 (null integrity)" : "5G-EA0 ciphering, 128-5G-IA2 integrity"), L("ngKSI + spare", [0x00], "ngKSI 0"), G("Replayed UE security capabilities", [L("Length", [4], 4), L("Capabilities", [0xf0, 0xf0, 0xf0, 0xf0], "echoes UE capabilities")]), L("IMEISV request", [0xe1], "IMEISV requested")]);
    return protect(3, inner);
  }
  function imeisvIe() { const d = ID.imeisv; const first = (Number(d[0]) << 4) | 0x05; const v = [first, ...bcd(d.slice(1))]; return G("IMEISV", [L("IEI", [0x77]), L("Length", u16(v.length), v.length), L("Identity", v, `IMEISV ${d}`)]); }
  function smcComplete(kind = "initial", opts = {}) {
    const rr = regRequest(kind, opts);
    const rb = bytesOf(rr);
    const inner = G("5GMM: Security mode complete", [...mmHdr(0x5e), imeisvIe(), G("NAS message container", [L("IEI", [0x71]), L("Length", u16(rb.length), rb.length), rr])]);
    return protect(4, inner);
  }
  const identityRequest = () => G("5GMM: Identity request", [...mmHdr(0x5b), L("Identity type", [0x03], "IMEI")]);
  const identityResponse = () => G("5GMM: Identity response", [...mmHdr(0x5c), imeiId()]);
  function pduEstReq(emergency) { return G("5GSM: PDU session establishment request", [...smHdr(0xc1), L("Integrity protection maximum data rate", [0xff, 0xff], "full data rate (UL/DL)"), L("PDU session type", [0x91], "IPv4"), L("SSC mode", [0xa1], "SSC mode 1"), emergency ? I("Note", "Emergency: UE does not send DNN or S-NSSAI; AMF uses emergency configuration") : null]); }
  function pduEstAccept(emergency) {
    const rule = [0x01, 0x00, 0x06, 0x31, 0x31, 0x01, 0x01, 0xff, 0x01];
    const dnn = [8, ...str(ID.dnn)];
    return G("5GSM: PDU session establishment accept", [...smHdr(0xc2), L("Selected PDU session type + SSC mode", [0x11], "IPv4, SSC mode 1"), G("Authorized QoS rules", [L("Length", u16(rule.length), rule.length), L("QoS rule 1", rule, "default rule, match-all packet filter, QFI 1")]), G("Session-AMBR", [L("Length", [6], 6), L("Value", [0x06, 0x00, 0x64, 0x06, 0x00, 0x64], "DL 100 Mbps / UL 100 Mbps")]), G("PDU address", [L("IEI", [0x29]), L("Length", [5], 5), L("IPv4", [0x01, ...ID.ueIp], ID.ueIp.join("."))]), emergency ? null : G("S-NSSAI", [L("IEI", [0x22]), L("Length", [1], 1), L("SST", [1], 1)]), G("DNN", [L("IEI", [0x25]), L("Length", [dnn.length], dnn.length), L("Value", dnn, emergency ? "sos (emergency DNN from AMF config)" : ID.dnn)])]);
  }
  function ulNasTransport(ptype, payload, extra = {}) {
    const pb = bytesOf(payload);
    const dnn = [8, ...str(ID.dnn)];
    const inner = G("5GMM: UL NAS transport", [...mmHdr(0x67), L("Payload container type", [ptype], ptype === 1 ? "N1 SM information" : "SMS"), G("Payload container", [L("Length", u16(pb.length), pb.length), payload]),
      ptype === 1 ? G("PDU session ID", [L("IEI", [0x12]), L("Value", [1], 1)]) : null,
      ptype === 1 ? L("Request type", [extra.emergency ? 0x83 : 0x81], extra.emergency ? "Initial emergency request" : "Initial request") : null,
      ptype === 1 && !extra.emergency ? G("S-NSSAI", [L("IEI", [0x22]), L("Length", [1], 1), L("SST", [1], 1)]) : null,
      ptype === 1 && !extra.emergency ? G("DNN", [L("IEI", [0x25]), L("Length", [dnn.length], dnn.length), L("Value", dnn, ID.dnn)]) : null]);
    return protect(2, inner);
  }
  function dlNasTransport(ptype, payload) {
    const pb = bytesOf(payload);
    const inner = G("5GMM: DL NAS transport", [...mmHdr(0x68), L("Payload container type", [ptype], ptype === 1 ? "N1 SM information" : "SMS"), G("Payload container", [L("Length", u16(pb.length), pb.length), payload]), ptype === 1 ? G("PDU session ID", [L("IEI", [0x12]), L("Value", [1], 1)]) : null]);
    return protect(2, inner);
  }
  function serviceRequest() {
    const v = [0xf4, ...u16((ID.amfSet << 6) | ID.amfPtr), ...u32(ID.tmsi)];
    return G("5GMM: Service request", [...mmHdr(0x4c), L("ngKSI + service type", [0x20], "ngKSI 0, mobile terminated services"), G("5G-S-TMSI", [L("Length", u16(v.length), v.length), L("Value", v, "set 1, pointer 1, TMSI 0x" + ID.tmsi.toString(16))])]);
  }
  const serviceAccept = () => protect(2, G("5GMM: Service accept", [...mmHdr(0x4e)]));
  function cfgUpdateCmd() { const taiBody = [0x01, ...ID.plmn, ...ID.tac2, ...ID.tac3]; return protect(2, G("5GMM: Configuration update command", [...mmHdr(0x54), G("TAI list", [L("IEI", [0x54]), L("Length", [taiBody.length], taiBody.length), L("Partial TAI list", taiBody, "TAC 0x000002, 0x000003")])])); }

  // ---------- SMS (TS 24.011 / 23.040) ----------
  function smsSubmit(text) {
    const g = gsm7(text); const da = bcd(ID.peer);
    return G("TPDU: SMS-SUBMIT", [L("First octet", [0x01], "TP-MTI SMS-SUBMIT, no VP"), L("TP-MR", [0x2a], 42), G("TP-DA", [L("Digits", [ID.peer.length - 1], ID.peer.length - 1), L("Type", [0x91], "international, E.164"), L("Address", da, ID.peer)]), L("TP-PID", [0], 0), L("TP-DCS", [0], "GSM 7-bit default alphabet"), L("TP-UDL", [g.septets], g.septets + " septets"), L("TP-UD", g.bytes, `"${text}"`)]);
  }
  function smsDeliver(text) {
    const g = gsm7(text); const oa = bcd(ID.peer);
    return G("TPDU: SMS-DELIVER", [L("First octet", [0x04], "TP-MTI SMS-DELIVER, no more messages"), G("TP-OA", [L("Digits", [ID.peer.length - 1], ID.peer.length - 1), L("Type", [0x91], "international, E.164"), L("Address", oa, ID.peer)]), L("TP-PID", [0], 0), L("TP-DCS", [0], "GSM 7-bit"), L("TP-SCTS", [0x62, 0x21, 0x20, 0x51, 0x13, 0x00, 0x00], "2026-12-02 15:31:00 +00"), L("TP-UDL", [g.septets], g.septets), L("TP-UD", g.bytes, `"${text}"`)]);
  }
  function rpData(dir, tpdu) {
    const tb = bytesOf(tpdu); const scB = [0x91, ...bcd(ID.sc)];
    const mo = dir === "mo";
    return G(`RP-DATA (${mo ? "MS→network" : "network→MS"})`, [L("Message type", [mo ? 0x00 : 0x01], mo ? "RP-DATA MS→N" : "RP-DATA N→MS"), L("Message reference", [0x01], 1), mo ? L("Originator address", [0x00], "empty") : G("Originator address", [L("Length", [scB.length], scB.length), L("SC address", scB, ID.sc)]), mo ? G("Destination address", [L("Length", [scB.length], scB.length), L("SC address", scB, ID.sc)]) : L("Destination address", [0x00], "empty"), G("RP-User data", [L("Length", [tb.length], tb.length), tpdu])]);
  }
  const rpAck = (dir) => G(`RP-ACK (${dir === "mo" ? "MS→network" : "network→MS"})`, [L("Message type", [dir === "mo" ? 0x02 : 0x03], dir === "mo" ? "RP-ACK MS→N" : "RP-ACK N→MS"), L("Message reference", [0x01], 1)]);
  function cpData(tiFlag, rp) { const rb = bytesOf(rp); return G("CP-DATA", [L("TI / protocol discriminator", [(tiFlag << 7) | 0x09], `TI flag ${tiFlag}, TI 0, PD SMS (9)`), L("Message type", [0x01], "CP-DATA"), G("CP-User data", [L("Length", [rb.length], rb.length), rp])]); }
  const cpAck = (tiFlag) => G("CP-ACK", [L("TI / protocol discriminator", [(tiFlag << 7) | 0x09], `TI flag ${tiFlag}, PD SMS`), L("Message type", [0x04], "CP-ACK")]);

  // =================================================================
  // NGAP (TS 38.413) — APER
  // =================================================================
  const CRIT = ["reject", "ignore", "notify"];
  const NGAP_PROC = { 4: "DownlinkNASTransport", 11: "HandoverNotification", 12: "HandoverPreparation", 13: "HandoverResourceAllocation", 14: "InitialContextSetup", 15: "InitialUEMessage", 16: "LocationReportingControl", 18: "LocationReport", 24: "Paging", 25: "PathSwitchRequest", 29: "PDUSessionResourceSetup", 41: "UEContextRelease", 46: "UplinkNASTransport", 49: "UplinkRANStatusTransfer", 7: "DownlinkRANStatusTransfer", 51: "WriteReplaceWarning", 8: "DownlinkUEAssociatedNRPPaTransport", 26: "PDUSessionResourceModify", 28: "PDUSessionResourceRelease", 42: "UEContextReleaseRequest", 50: "UplinkUEAssociatedNRPPaTransport" };
  const PDU_KIND = ["initiatingMessage", "successfulOutcome", "unsuccessfulOutcome"];
  function ie(id, crit, name, valueNode) {
    const vb = bytesOf(valueNode);
    return G(`IE ${name}`, [L("id", u16(id), `${id} (id-${name})`), L("criticality", [crit << 6], CRIT[crit]), L("value length (open type)", lenDet(vb.length), vb.length), valueNode]);
  }
  function apPdu(protoName, procNames, kind, proc, crit, ies, msgName) {
    const cont = G("protocolIEs", [L("extension bit + IE count", [0x00, ...u16(ies.length)], `${ies.length} IEs`), ...ies]);
    const cb = bytesOf(cont);
    return G(`${protoName}-PDU: ${msgName}`, [L("PDU choice", [kind << 5], PDU_KIND[kind]), L("procedureCode", [proc], `${proc} (id-${procNames[proc] || "?"})`), L("criticality", [crit << 6], CRIT[crit]), L("value length (open type)", lenDet(cb.length), cb.length), cont]);
  }
  const ngap = (kind, proc, crit, ies, name) => apPdu("NGAP", NGAP_PROC, kind, proc, crit, ies, name);
  const V = {
    amfId: (v = ID.amfId) => L("AMF-UE-NGAP-ID", bigInt(v, 3), v),
    ranId: (v = ID.ranId) => L("RAN-UE-NGAP-ID", bigInt(v, 2), v),
    nas: (nasNode) => { const nb = bytesOf(nasNode); return G("NAS-PDU (OCTET STRING)", [L("length", lenDet(nb.length), nb.length), nasNode]); },
    uli: (nci = ID.nci, tac = ID.tac, ntn) => {
      const w = new BW().bits(1, 2).bits(0, 1).bits(0, 2).bits(0, 1).bits(0, 1).oct(ID.plmn);
      w.bits(Math.floor(nci / 2 ** 4), 32).bits(nci % 16, 4).bits(0, 1).bits(0, 1).oct(ID.plmn).oct(tac);
      return L("UserLocationInformation", w.out(), "userLocationInformationNR", [I("NR-CGI", `${plmnTxt}, NCI 0x${nci.toString(16).padStart(9, "0")}`), I("TAI", `${plmnTxt}, TAC 0x${hex(tac).replace(/ /g, "")}`), ntn ? I("NR NTN TAI Information (Rel-17, id 287)", "serving PLMN, TAC list in the NTN cell, UE-derived TAC. Shown here but not encoded in the hex") : null].filter(Boolean));
    },
    enumExt: (name, idx, bitsN, label) => L(name, new BW().bits(0, 1).bits(idx, bitsN).out(), label),
    guami: () => L("GUAMI", [0x00, ...ID.plmn, ID.amfRegion, ...u16((ID.amfSet << 6) | ID.amfPtr)], `${plmnTxt}, region ${ID.amfRegion}, set ${ID.amfSet}, pointer ${ID.amfPtr}`),
    allowedNssai: () => L("AllowedNSSAI", [0x00, 0x01], "1 item: SST 1"),
    ueSecCap: () => L("UESecurityCapabilities", new BW().bits(0, 2).bits(0, 1).bits(0xe000, 16).bits(0, 1).bits(0xe000, 16).bits(0, 1).bits(0xe000, 16).bits(0, 1).bits(0xe000, 16).out(), "NR EA1-3 / IA1-3, E-UTRA EA1-3 / IA1-3"),
    secKey: () => { const k = rnd(32); return L("SecurityKey (KgNB, 256 bits)", k, hex(k).replace(/ /g, "").slice(0, 24) + "…"); },
    fiveGSTmsi: () => L("FiveG-S-TMSI", [...new BW().bits(0, 2).bits(ID.amfSet, 10).bits(ID.amfPtr, 6).out(), ...u32(ID.tmsi)], `set ${ID.amfSet}, pointer ${ID.amfPtr}, TMSI 0x${ID.tmsi.toString(16)}`),
    cause: (grp, val, bitsN, label) => L("Cause", new BW().bits(grp, 3).bits(0, 1).bits(val, bitsN).out(), label),
  };
  // GTP tunnel (UPTransportLayerInformation)
  function gtpTunnel(ip, teid, choicePrefixBits) {
    const w = new BW(); if (choicePrefixBits) choicePrefixBits(w);
    w.bits(0, 1).bits(0, 1).bits(0, 1).bits(0, 1).bits(31, 8).oct(ip).oct(u32(teid));
    return w;
  }
  function puSetupReqTransfer(emergency) {
    const ul = L("UL-NGU-UP-TNLInformation", gtpTunnel(ID.upfIp, ID.ulTeid).out(), `UPF ${ID.upfIp.join(".")}, TEID 0x${ID.ulTeid.toString(16).padStart(8, "0")}`);
    const pt = V.enumExt("PDUSessionType", 0, 3, "ipv4");
    const q = new BW().bits(0, 6).bits(0, 1).bits(0, 2).bits(0, 1).bits(1, 6) // list count, item ext, 2 opts, QFI ext + QFI 1
      .bits(0, 1).bits(0, 4).bits(0, 2) // QosFlowLevelQosParameters ext, 4 opts, choice nonDynamic5QI
      .bits(0, 1).bits(0, 4).bits(0, 1).align().bits(9, 8) // NonDynamic5QI ext, 4 opts, 5QI ext + 9
      .bits(0, 1).bits(0, 1).bits((emergency ? 1 : 15) - 1, 4).bits(0, 1).bits(0, 1).bits(0, 1).bits(1, 1).out(); // ARP
    const ql = L("QosFlowSetupRequestList", q, `QFI 1, 5QI 9, ARP ${emergency ? 1 : 15}`);
    return G("PDUSessionResourceSetupRequestTransfer", [L("extension bit + IE count", [0x00, 0x00, 0x03], "3 IEs"), ie(139, 0, "UL-NGU-UP-TNLInformation", ul), ie(134, 0, "PDUSessionType", pt), ie(136, 0, "QosFlowSetupRequestList", ql)]);
  }
  function puSetupListSUReq(nasNode, emergency) {
    const tr = puSetupReqTransfer(emergency); const tb = bytesOf(tr);
    const nb = bytesOf(nasNode);
    const head = [0x00, 0x40, 0x01]; // count-1, ext/nasPresent/ieExt bits, pDUSessionID (aligned octet)
    const sn = new BW().bits(0, 1).bits(0, 1).bits(0, 1).bits(0x01, 8).out();
    return G("PDUSessionResourceSetupListSUReq", [L("item count / presence bits / PDU session ID", head, "1 item, PDU session 1"), G("pDUSessionNAS-PDU", [L("length", lenDet(nb.length), nb.length), nasNode]), L("s-NSSAI", sn, "SST 1"), G("pDUSessionResourceSetupRequestTransfer", [L("length", lenDet(tb.length), tb.length), tr])]);
  }
  function puSetupResTransfer(ip, teid) {
    const w = new BW().bits(0, 1).bits(0, 4).bits(0, 1).bits(0, 1); // seq ext + 4 opts, QosFlowPerTNLInformation ext+opt
    w.bits(0, 1).bits(0, 1).bits(0, 1).bits(0, 1).bits(31, 8).oct(ip).oct(u32(teid));
    w.bits(0, 6).bits(0, 1).bits(0, 2).bits(0, 1).bits(1, 6);
    return L("PDUSessionResourceSetupResponseTransfer", w.out(), `DL tunnel gNB ${ip.join(".")}, TEID 0x${teid.toString(16).padStart(8, "0")}, QFI 1`);
  }
  function puSetupListSURes(ip, teid) {
    const tr = puSetupResTransfer(ip, teid); const tb = bytesOf(tr);
    return G("PDUSessionResourceSetupListSURes", [L("item count / presence bits / PDU session ID", [0x00, 0x00, 0x01], "1 item, PDU session 1"), L("length", lenDet(tb.length), tb.length), tr]);
  }
  function targetId(nci = ID.nci2) {
    // CHOICE targetRANNodeID(0 of 2+ext) -> TargetRANNodeID{globalRANNodeID CHOICE globalGNB-ID, selectedTAI}
    const w = new BW().bits(0, 2).bits(0, 1).bits(0, 1) // TargetID choice idx0 (2 bits), seq ext, opt
      .bits(0, 2) // GlobalRANNodeID choice idx 0 (3 alts + choice-ext -> 2 bits)
      .bits(0, 1).bits(0, 1).oct(ID.plmn) // GlobalGNB-ID ext, opt, PLMN
      .bits(0, 1).bits(32 - 22, 4).align().oct(u32(0x00000002)) // gNB-ID choice idx0, BIT STRING(22..32) len
      .bits(0, 1).bits(0, 1).oct(ID.plmn).oct(ID.tac2); // selectedTAI
    return L("TargetID", w.out(), `target gNB-ID 2, TAI TAC 0x000002`, [I("Encoding", "Best-effort APER of nested CHOICE/SEQUENCE")]);
  }
  const transparent = (name, n) => { const b = rnd(n); return G(name, [L("length", lenDet(b.length), b.length), L("RRC container (opaque)", b, "HandoverPreparationInformation / RRCReconfiguration, opaque to the core", [I("Note", "Random filler bytes, not a real RRC encoding")])]); };

  // =================================================================
  // XnAP (TS 38.423) — outer PDU + simple IEs; complex IEs opaque
  // =================================================================
  const XN_PROC = { 0: "handoverPreparation", 1: "sNStatusTransfer", 6: "uEContextRelease", 29: "handoverSuccess" };
  const xnap = (kind, proc, crit, ies, name) => apPdu("XnAP", XN_PROC, kind, proc, crit, ies, name);
  const xnId = (name, v) => L(name, bigInt(v, 2), v);
  const opaqueIe = (name, n, note) => { const b = rnd(n); return L(name, b, "abbreviated", [I("Note", note || "Placeholder bytes. Wireshark will flag this IE as malformed")]); };

  // =================================================================
  // PFCP (TS 29.244)
  // =================================================================
  const PFCP_T = { 50: "Session Establishment Request", 51: "Session Establishment Response", 52: "Session Modification Request", 53: "Session Modification Response", 54: "Session Deletion Request", 55: "Session Deletion Response", 56: "Session Report Request", 57: "Session Report Response" };
  const pie = (type, name, valNode) => { const vb = bytesOf(valNode); return G(name, [L("IE type", u16(type), type), L("IE length", u16(vb.length), vb.length), valNode]); };
  const pgrp = (type, name, kids) => pie(type, name, G("grouped", kids));
  function pfcp(type, seid, seq, ies) {
    const body = G("IEs", ies); const bb = bytesOf(body);
    return G(`PFCP: ${PFCP_T[type]}`, [L("Flags", [0x21], "version 1, S=1 (SEID present)"), L("Message type", [type], `${type} (${PFCP_T[type]})`), L("Length", u16(bb.length + 12), bb.length + 12), L("SEID", [...u32(0), ...u32(seid)], seid), L("Sequence number", u24(seq), seq), L("Spare", [0], ""), body]);
  }
  const P = {
    nodeId: (ip) => pie(60, "Node ID", L("IPv4", [0x00, ...ip], ip.join("."))),
    fseid: (seid, ip) => pie(57, "CP F-SEID", L("Value", [0x02, ...u32(0), ...u32(seid), ...ip], `SEID ${seid} @ ${ip.join(".")}`)),
    cause: () => pie(19, "Cause", L("Value", [1], "Request accepted")),
    createPdr: (id, srcIf, teid, ip) => pgrp(1, `Create PDR ${id}`, [pie(56, "PDR ID", L("Value", u16(id), id)), pie(29, "Precedence", L("Value", u32(255), 255)), pgrp(2, "PDI", [pie(20, "Source Interface", L("Value", [srcIf], srcIf === 0 ? "Access" : "Core")), teid ? pie(21, "F-TEID", L("Value", [0x01, ...u32(teid), ...ip], `TEID 0x${teid.toString(16).padStart(8, "0")} @ ${ip.join(".")}`)) : pie(93, "UE IP Address", L("Value", [0x02, ...ID.ueIp], ID.ueIp.join(".") + " (destination)"))]), pie(108, "FAR ID", L("Value", u32(id), id))]),
    createFar: (id, dstIf, ohc) => pgrp(3, `Create FAR ${id}`, [pie(108, "FAR ID", L("Value", u32(id), id)), pie(44, "Apply Action", L("Value", [ohc === null ? 0x04 : 0x02], ohc === null ? "BUFF (buffer until gNB tunnel known)" : "FORW")), pgrp(4, "Forwarding Parameters", [pie(42, "Destination Interface", L("Value", [dstIf], dstIf === 0 ? "Access" : "Core"))])]),
    updateFar: (id, ip, teid) => pgrp(10, `Update FAR ${id}`, [pie(108, "FAR ID", L("Value", u32(id), id)), pie(44, "Apply Action", L("Value", [0x02], "FORW")), pgrp(11, "Update Forwarding Parameters", [pie(42, "Destination Interface", L("Value", [0], "Access")), pie(84, "Outer Header Creation", L("Value", [0x01, 0x00, ...u32(teid), ...ip], `GTP-U/UDP/IPv4 TEID 0x${teid.toString(16).padStart(8, "0")} → ${ip.join(".")}`))])]),
    upFteid: () => pgrp(8, "Created PDR", [pie(56, "PDR ID", L("Value", u16(1), 1)), pie(21, "Local F-TEID", L("Value", [0x01, ...u32(ID.ulTeid), ...ID.upfIp], `TEID 0x${ID.ulTeid.toString(16).padStart(8, "0")} @ ${ID.upfIp.join(".")}`))]),
  };

  // =================================================================
  // SBI (HTTP/2 + JSON) tree from a request/response description
  // =================================================================
  function jsonTree(name, obj) {
    if (obj === null || typeof obj !== "object") return I(name, JSON.stringify(obj));
    const kids = Object.entries(obj).map(([k, v]) => jsonTree(k, v));
    return { n: name, v: Array.isArray(obj) ? `[${obj.length}]` : "", c: kids, info: true, group: true };
  }
  function sbiTree(s) {
    const head = s.status ? `HTTP/2 ${s.status}` : `${s.method} ${s.path}`;
    const bodyBytes = s.body ? str(JSON.stringify(s.body, null, 0)) : [];
    const kids = [I(":" + (s.status ? "status" : "method"), s.status || s.method)];
    if (!s.status) kids.push(I(":path", s.path));
    if (s.body) kids.push(I("content-type", s.ctype || "application/json"));
    if (s.loc) kids.push(I("location", s.loc));
    const root = G(`${s.service}: ${head}`, [s.body ? L("DATA frame payload (JSON)", bodyBytes, `${bodyBytes.length} bytes`, [jsonTree("JSON body", s.body)]) : null]);
    root.c.unshift(...kids);
    if (s.note) root.c.push(I("Note", s.note));
    return root;
  }

  // =================================================================
  // Network packet builders (Ethernet / IPv4 / SCTP / UDP / TCP)
  // =================================================================
  const HOSTS = { gNB: [10, 10, 0, 11], gNBT: [10, 10, 0, 12], AMF: [10, 20, 0, 1], SMF: [10, 20, 0, 2], UPF: [10, 20, 0, 3], AUSF: [10, 20, 0, 4], UDM: [10, 20, 0, 5], PCF: [10, 20, 0, 6], SMSF: [10, 20, 0, 7], CBCF: [10, 20, 0, 8], NRF: [10, 20, 0, 9], LMF: [10, 20, 0, 10], SMSC: [10, 30, 0, 1], NSSF: [10, 20, 0, 11], GMLC: [10, 20, 0, 12], NRF2: [10, 20, 0, 9], UE: [10, 45, 0, 2], PCSCF: [10, 40, 0, 1], ICSCF: [10, 40, 0, 2], SCSCF: [10, 40, 0, 3], REMOTE: [10, 99, 0, 1] };
  const mac = (ip) => [0x02, 0x00, ip[0], ip[1], ip[2], ip[3]];
  function csum16(arr) { let s = 0; for (let i = 0; i < arr.length; i += 2) s += (arr[i] << 8) + (arr[i + 1] || 0); while (s >> 16) s = (s & 0xffff) + (s >> 16); return (~s) & 0xffff; }
  const CRC32C = (() => { const t = new Uint32Array(256); for (let i = 0; i < 256; i++) { let c = i; for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0x82f63b78 : c >>> 1; t[i] = c >>> 0; } return (a) => { let c = 0xffffffff; for (const x of a) c = t[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }; })();
  const CRC32 = (() => { const t = new Uint32Array(256); for (let i = 0; i < 256; i++) { let c = i; for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1; t[i] = c >>> 0; } return (a) => { let c = 0xffffffff; for (const x of a) c = t[(c ^ x) & 255] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }; })();
  let ipId = 1;
  function ipv4(src, dst, proto, payload) {
    const h = [0x45, 0x00, ...u16(20 + payload.length), ...u16(ipId++ & 0xffff), 0x40, 0x00, 64, proto, 0, 0, ...src, ...dst];
    const c = csum16(h); h[10] = c >> 8; h[11] = c & 255;
    return [...mac(dst), ...mac(src), 0x08, 0x00, ...h, ...payload];
  }
  function sctpData(sp, dp, vtag, tsn, sid, ssn, ppid, data) {
    const pad = (4 - (data.length % 4)) % 4;
    const chunk = [0x00, 0x03, ...u16(16 + data.length), ...u32(tsn), ...u16(sid), ...u16(ssn), ...u32(ppid), ...data, ...new Array(pad).fill(0)];
    const pkt = [...u16(sp), ...u16(dp), ...u32(vtag), 0, 0, 0, 0, ...chunk];
    const c = CRC32C(pkt); // stored little-endian per RFC 3309
    pkt[8] = c & 255; pkt[9] = (c >>> 8) & 255; pkt[10] = (c >>> 16) & 255; pkt[11] = (c >>> 24) & 255;
    return pkt;
  }
  function udp(src, dst, sp, dp, data) {
    const len = 8 + data.length; const u = [...u16(sp), ...u16(dp), ...u16(len), 0, 0, ...data];
    const pseudo = [...src, ...dst, 0, 17, ...u16(len), ...u];
    const c = csum16(pseudo) || 0xffff; u[6] = c >> 8; u[7] = c & 255; return u;
  }
  function tcp(src, dst, sp, dp, seq, ack, data) {
    const t = [...u16(sp), ...u16(dp), ...u32(seq), ...u32(ack), 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0, ...data];
    const pseudo = [...src, ...dst, 0, 6, ...u16(t.length), ...t];
    const c = csum16(pseudo); t[16] = c >> 8; t[17] = c & 255; return t;
  }
  // HTTP/2 + HPACK (literal header fields without indexing, no Huffman)
  function hpInt(v, prefixBits, firstByteFlags) { const max = (1 << prefixBits) - 1; if (v < max) return [firstByteFlags | v]; const o = [firstByteFlags | max]; v -= max; while (v >= 128) { o.push((v & 127) | 128); v >>= 7; } o.push(v); return o; }
  const hpStr = (s) => { const b = str(s); return [...hpInt(b.length, 7, 0), ...b]; };
  const hpIdxName = (idx, val) => [...hpInt(idx, 4, 0x00), ...hpStr(val)];
  const hpNew = (name, val) => [0x00, ...hpStr(name), ...hpStr(val)];
  const h2frame = (type, flags, sid, payload) => [...u24(payload.length), type, flags, ...u32(sid), ...payload];
  const PREFACE = str("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

  // =================================================================
  // PCAP writer
  // =================================================================
  function buildPcap(steps, opts = {}) {
    const recs = []; let t = 1764689500 * 1e6; // µs
    const sctp = {}; const tcpS = {}; const h2 = {};
    const PORTS = { NGAP: 38412, XnAP: 38422 };
    const PPID = { NGAP: 60, XnAP: 61 };
    for (const st of steps) {
      t += Math.round((st.dt || 2) * 1000);
      const enc = st.enc; if (!enc || !enc.wire) continue;
      const w = enc.wire; const src = HOSTS[w.src], dst = HOSTS[w.dst];
      if (!src || !dst) continue;
      let frames = [];
      if (w.proto === "NGAP" || w.proto === "XnAP") {
        const assoc = [w.src, w.dst].sort().join("-") + w.proto;
        const a = sctp[assoc] || (sctp[assoc] = { tsn: {}, ssn: {} });
        const dir = w.src + ">" + w.dst;
        a.tsn[dir] = (a.tsn[dir] || 1000) + 1; a.ssn[dir] = (a.ssn[dir] === undefined ? 0 : a.ssn[dir] + 1);
        const client = w.proto === "NGAP" ? (w.src.startsWith("gNB") ? w.src : w.dst) : [w.src, w.dst].sort()[0];
        const sp = w.src === client ? 40000 + src[3] : PORTS[w.proto], dp = w.dst === client ? 40000 + dst[3] : PORTS[w.proto];
        frames.push(ipv4(src, dst, 132, sctpData(sp, dp, 0x1000 + dst[3], a.tsn[dir], w.ue ? 1 : 0, a.ssn[dir] & 0xffff, PPID[w.proto], enc.bytes)));
      } else if (w.proto === "SIP") {
        frames.push(ipv4(src, dst, 17, udp(src, dst, 5060, 5060, enc.bytes)));
      } else if (w.proto === "PFCP") {
        frames.push(ipv4(src, dst, 17, udp(src, dst, 8805, 8805, enc.bytes)));
      } else if (w.proto === "HTTP2") {
        const s = w.sbi; const isResp = !!s.status;
        const cli = isResp ? w.dst : w.src, srv = isResp ? w.src : w.dst;
        const key = cli + ">" + srv;
        const c = h2[key] || (h2[key] = { next: 1, open: [], started: false, cseq: 1000, sseq: 5000, cport: 50000 + HOSTS[srv][3] * 10 + HOSTS[cli][3] });
        const cip = HOSTS[cli], sip = HOSTS[srv];
        const segs = []; // [fromClient, bytes]
        if (!isResp) {
          if (!c.started) { segs.push([true, [...PREFACE, ...h2frame(4, 0, 0, [])]]); segs.push([false, [...h2frame(4, 0, 0, []), ...h2frame(4, 1, 0, [])]]); c.started = true; }
          const sid = c.next; c.next += 2; c.open.push(sid);
          const body = s.body ? str(JSON.stringify(s.body)) : [];
          const hb = [...(s.method === "GET" ? [0x82] : s.method === "POST" ? [0x83] : hpIdxName(2, s.method)), 0x86, ...hpIdxName(4, s.path), ...hpIdxName(1, w.dst.toLowerCase() + ".5gc.mnc001.mcc001.3gppnetwork.org"), ...(s.body ? hpIdxName(31, s.ctype || "application/json") : [])];
          segs.push([true, [...h2frame(1, s.body ? 4 : 5, sid, hb), ...(s.body ? h2frame(0, 1, sid, body) : [])]]);
        } else {
          const sid = c.open.shift() || 1;
          const body = s.body ? str(JSON.stringify(s.body)) : [];
          const hb = [...(s.status === 200 ? [0x88] : s.status === 204 ? [0x89] : hpIdxName(8, String(s.status))), ...(s.body ? hpIdxName(31, s.ctype || "application/json") : []), ...(s.loc ? hpIdxName(46, s.loc) : [])];
          segs.push([false, [...h2frame(1, s.body ? 4 : 5, sid, hb), ...(s.body ? h2frame(0, 1, sid, body) : [])]]);
        }
        for (const [fc, data] of segs) {
          if (fc) { frames.push(ipv4(cip, sip, 6, tcp(cip, sip, c.cport, 80, c.cseq, c.sseq, data))); c.cseq += data.length; }
          else { frames.push(ipv4(sip, cip, 6, tcp(sip, cip, 80, c.cport, c.sseq, c.cseq, data))); c.sseq += data.length; }
        }
      }
      frames.forEach((f, i) => recs.push([t + i * 20, f]));
    }
    const out = [...u32le(0xa1b2c3d4), 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, ...u32le(65535), ...u32le(1)];
    for (const [ts, f] of recs) out.push(...u32le(Math.floor(ts / 1e6)), ...u32le(ts % 1e6), ...u32le(f.length), ...u32le(f.length), ...f);
    return { bytes: new Uint8Array(out), count: recs.length };
  }
  function u32le(n) { return [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255]; }
  // text2pcap-compatible hex dump of the same frames (Wireshark: File > Import from Hex Dump)
  function pcapToText(pcap) {
    const b = pcap; let p = 24; const lines = [];
    while (p + 16 <= b.length) {
      const len = b[p + 8] | (b[p + 9] << 8) | (b[p + 10] << 16) | (b[p + 11] << 24); p += 16;
      for (let o = 0; o < len; o += 16) lines.push(o.toString(16).padStart(6, "0") + "  " + hex(b.slice(p + o, p + Math.min(o + 16, len))));
      lines.push(""); p += len;
    }
    return lines.join("\n");
  }
  // minimal ZIP (store, no compression)
  function zip(files) {
    const out = []; const central = []; let off = 0;
    for (const f of files) {
      const name = str(f.name); const data = Array.from(f.data); const crc = CRC32(data);
      const lh = [...u32le(0x04034b50), 20, 0, 0, 0, 0, 0, 0, 0x21, 0x5d, ...u32le(crc), ...u32le(data.length), ...u32le(data.length), name.length & 255, name.length >> 8, 0, 0, ...name];
      central.push([...u32le(0x02014b50), 20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0x5d, ...u32le(crc), ...u32le(data.length), ...u32le(data.length), name.length & 255, name.length >> 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, ...u32le(off), ...name]);
      for (const x of lh) out.push(x); for (const x of data) out.push(x); off += lh.length + data.length;
    }
    const cd = central.flat(); const cdOff = off;
    for (const x of cd) out.push(x);
    out.push(...u32le(0x06054b50), 0, 0, 0, 0, files.length & 255, files.length >> 8, files.length & 255, files.length >> 8, ...u32le(cd.length), ...u32le(cdOff), 0, 0);
    return new Uint8Array(out);
  }

  return { L, G, I, bytesOf, layout, hex, ID, NAS: { regRequest, regAccept, regComplete, regReject, authRequest, authResponse, smc, smcComplete, identityRequest, identityResponse, pduEstReq, pduEstAccept, ulNasTransport, dlNasTransport, serviceRequest, serviceAccept, cfgUpdateCmd, protect }, SMS: { smsSubmit, smsDeliver, rpData, rpAck, cpData, cpAck }, ngap, xnap, ie, V, xnId, opaqueIe, puSetupListSUReq, puSetupListSURes, puSetupReqTransfer, puSetupResTransfer, lenDet, protectFn: protect, gtpTunnel, targetId, transparent, BW, bigInt, u16, u32, u24, rnd, str, gsm7, pfcp, P, sbiTree, buildPcap, pcapToText, zip, HOSTS };
})();
if (typeof module !== "undefined") module.exports = CF;
