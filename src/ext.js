/* ===== More procedures (v2): deregistration, service request, sessions, EPS interworking, slicing, EAP-AKA', IMS / VoNR, location, NTN extras ===== */
"use strict";
(function (CF, P) {
  const { L, G, I, NAS, ngap, ie, V, ID, bytesOf, BW, u16, u32, str, rnd } = CF;
  const SUPI = ID.supi;
  const fin = (tree, wire, status) => ({ tree, bytes: bytesOf(tree), wire, status: status || "spec" });
  const n2 = (src, dst, pdu, status) => fin(pdu, { proto: "NGAP", src, dst, ue: true }, status);
  const sbi = (src, dst, s) => fin(CF.sbiTree(s), { proto: "HTTP2", src, dst, sbi: s }, "spec");
  const pf = (src, dst, msg) => fin(msg, { proto: "PFCP", src, dst }, "spec");
  const sipw = (src, dst, tree) => fin(tree, { proto: "SIP", src, dst }, "spec");
  const rrc = (name, fields, nas) => { const kids = fields.map(([k, v]) => I(k, v)); if (nas) kids.push(G("dedicatedNAS-Message", [nas])); const t = G(`NR RRC: ${name}`, kids); return { tree: t, bytes: bytesOf(t), wire: null, status: nas ? "nas" : "none" }; };
  const act = (name, fields) => ({ tree: G(name, fields.map(([k, v]) => I(k, v))), bytes: [], wire: null, status: "none" });
  const prot = (inner) => NAS.protect(2, inner);

  // ---------------- NAS additions (TS 24.501) ----------------
  const mm = (t, name) => [L("Extended protocol discriminator", [0x7e], "5G mobility management messages (0x7e)"), L("Security header type", [0x00], "Plain NAS message"), L("Message type", [t], `${name} (0x${t.toString(16)})`)];
  const sm = (t, name) => [L("Extended protocol discriminator", [0x2e], "5G session management messages (0x2e)"), L("PDU session identity", [1], 1), L("Procedure transaction identity", [1], 1), L("Message type", [t], `${name} (0x${t.toString(16)})`)];
  const gutiV = () => [0xf2, ...ID.plmn, ID.amfRegion, ...u16((ID.amfSet << 6) | ID.amfPtr), ...u32(ID.tmsi)];
  const gutiNew = () => [0xf2, ...ID.plmn, ID.amfRegion, ...u16((ID.amfSet << 6) | ID.amfPtr), ...u32(0xc0ffee77)];
  const sTmsi = () => [0xf4, ...u16((ID.amfSet << 6) | ID.amfPtr), ...u32(ID.tmsi)];
  const N = {
    deregUeOrig: (switchOff, unavail) => prot(G("5GMM: Deregistration request (UE originating)", [...mm(0x45, "Deregistration request (UE originating)"), L("De-registration type + ngKSI", [switchOff ? 0x09 : 0x01], `${switchOff ? "switch off" : "normal de-registration"}, 3GPP access, ngKSI 0`), G("5GS mobile identity", [L("Length", u16(11), 11), L("5G-GUTI", gutiV(), "TMSI 0x" + ID.tmsi.toString(16))]), unavail ? I("Unavailability information (Rel-18)", "type: satellite coverage gap, start in 120 s, duration 900 s. Shown here, not encoded in the hex [guess on IE layout]") : null])),
    deregAccUeOrig: () => prot(G("5GMM: Deregistration accept (UE originating)", [...mm(0x46, "Deregistration accept (UE originating)")])),
    deregUeTerm: () => prot(G("5GMM: Deregistration request (UE terminated)", [...mm(0x47, "Deregistration request (UE terminated)"), L("De-registration type", [0x01], "re-registration not required, 3GPP access"), G("5GMM cause", [L("IEI", [0x58]), L("Cause", [0x07], "#7 5GS services not allowed")])])),
    deregAccUeTerm: () => prot(G("5GMM: Deregistration accept (UE terminated)", [...mm(0x48, "Deregistration accept (UE terminated)")])),
    srData: () => G("5GMM: Service request", [...mm(0x4c, "Service request"), L("ngKSI + service type", [0x10], "ngKSI 0, service type data"), G("5G-S-TMSI", [L("Length", u16(7), 7), L("Value", sTmsi(), "set 1, pointer 1, TMSI 0x" + ID.tmsi.toString(16))]), G("Uplink data status", [L("IEI", [0x40]), L("Length", [2], 2), L("PSI flags", [0x02, 0x00], "PDU session 1 has pending uplink data")]), G("PDU session status", [L("IEI", [0x50]), L("Length", [2], 2), L("PSI flags", [0x02, 0x00], "PDU session 1 active")])]),
    saData: () => prot(G("5GMM: Service accept", [...mm(0x4e, "Service accept"), G("PDU session status", [L("IEI", [0x50]), L("Length", [2], 2), L("PSI flags", [0x02, 0x00], "PDU session 1")]), G("PDU session reactivation result", [L("IEI", [0x26]), L("Length", [2], 2), L("PSI flags", [0x00, 0x00], "all reactivated successfully")])])),
    cuc: () => prot(G("5GMM: Configuration update command", [...mm(0x54, "Configuration update command"), L("Configuration update indication", [0xd1], "acknowledgement requested"), G("5G-GUTI", [L("IEI", [0x77]), L("Length", u16(11), 11), L("New 5G-GUTI", gutiNew(), "new TMSI 0xc0ffee77")]), G("Allowed NSSAI", [L("IEI", [0x15]), L("Length", [4], 4), L("S-NSSAI 1", [0x01, 0x01], "SST 1 (eMBB)"), L("S-NSSAI 2", [0x01, 0x02], "SST 2 (URLLC)")])])),
    cucComplete: () => prot(G("5GMM: Configuration update complete", [...mm(0x55, "Configuration update complete")])),
    relReq: () => G("5GSM: PDU session release request", [...sm(0xd1, "PDU session release request"), G("5GSM cause", [L("IEI", [0x59]), L("Cause", [36], "#36 regular deactivation")])]),
    relCmd: () => G("5GSM: PDU session release command", [...sm(0xd3, "PDU session release command"), L("5GSM cause", [36], "#36 regular deactivation")]),
    relCpl: () => G("5GSM: PDU session release complete", [...sm(0xd4, "PDU session release complete")]),
    modCmd: () => {
      const rule = [0x02, 0x00, 0x06, 0x21, 0x32, 0x01, 0x01, 0x0a, 0x02];
      const fd = [0x02, 0x20, 0x41, 0x01, 0x01, 0x01];
      return G("5GSM: PDU session modification command", [...sm(0xcb, "PDU session modification command"), G("Authorized QoS rules", [L("IEI", [0x7a]), L("Length", u16(rule.length), rule.length), L("QoS rule 2", rule, "create, 1 packet filter (bidirectional), precedence 10, QFI 2", [I("Note", "Real VoNR rules filter on the RTP 5-tuple; match-all used here to keep it short")])]), G("Authorized QoS flow descriptions", [L("IEI", [0x79]), L("Length", u16(fd.length), fd.length), L("QoS flow description QFI 2", fd, "create new flow, 5QI 1")])]);
    },
    modCpl: () => G("5GSM: PDU session modification complete", [...sm(0xcc, "PDU session modification complete")]),
  };
  const ulNas = (ptype, payload, typeTxt) => { const pb = bytesOf(payload); return prot(G("5GMM: UL NAS transport", [...mm(0x67, "UL NAS transport"), L("Payload container type", [ptype], typeTxt || (ptype === 1 ? "N1 SM information" : "LPP")), G("Payload container", [L("Length", u16(pb.length), pb.length), payload]), ptype === 1 ? G("PDU session ID", [L("IEI", [0x12]), L("Value", [1], 1)]) : null])); };
  const dlNas = (ptype, payload, typeTxt) => { const pb = bytesOf(payload); return prot(G("5GMM: DL NAS transport", [...mm(0x68, "DL NAS transport"), L("Payload container type", [ptype], typeTxt || (ptype === 1 ? "N1 SM information" : "LPP")), G("Payload container", [L("Length", u16(pb.length), pb.length), payload]), ptype === 1 ? G("PDU session ID", [L("IEI", [0x12]), L("Value", [1], 1)]) : null])); };
  const lpp = (name) => { const b = rnd(14); return L("LPP-Message (" + name + ")", b, name, [I("Note", "Placeholder bytes, not a real UPER LPP encoding. Wireshark flags it")]); };

  // EAP-AKA' (RFC 9048)
  const SNN = str(ID.snn);
  function eapChallenge() {
    const rand = rnd(16), autn = rnd(16), macv = rnd(16);
    const kids = [L("Code", [1], "Request"), L("Identifier", [1], 1), null, L("Type", [50], "EAP-AKA' (50)"), L("Subtype", [1], "AKA-Challenge"), L("Reserved", [0, 0]),
      L("AT_RAND", [1, 5, 0, 0, ...rand], "RAND"), L("AT_AUTN", [2, 5, 0, 0, ...autn], "AUTN"), L("AT_KDF_INPUT", [23, 9, 0, SNN.length, ...SNN], ID.snn), L("AT_KDF", [24, 1, 0, 1], "KDF 1 (HMAC-SHA-256)"), L("AT_MAC", [11, 5, 0, 0, ...macv], "MAC over the EAP packet (illustrative)")];
    const len = kids.filter(Boolean).reduce((a, k) => a + k.b.length, 0) + 2; kids[2] = L("Length", u16(len), len);
    return G("EAP-Request/AKA'-Challenge", kids);
  }
  function eapResponse() {
    const kids = [L("Code", [2], "Response"), L("Identifier", [1], 1), null, L("Type", [50], "EAP-AKA'"), L("Subtype", [1], "AKA-Challenge"), L("Reserved", [0, 0]), L("AT_RES", [3, 3, 0, 64, ...rnd(8)], "RES (64 bits)"), L("AT_MAC", [11, 5, 0, 0, ...rnd(16)], "MAC")];
    const len = kids.filter(Boolean).reduce((a, k) => a + k.b.length, 0) + 2; kids[2] = L("Length", u16(len), len);
    return G("EAP-Response/AKA'-Challenge", kids);
  }
  const eapSuccess = () => G("EAP-Success", [L("Code", [3], "Success"), L("Identifier", [1], 1), L("Length", [0, 4], 4)]);
  const tlve = (iei, name, node) => { const b = bytesOf(node); return G(name, [L("IEI", [iei]), L("Length", u16(b.length), b.length), node]); };
  const authReqEap = () => G("5GMM: Authentication request (EAP)", [...mm(0x56, "Authentication request"), L("ngKSI + spare", [0x00], "ngKSI 0"), G("ABBA", [L("Length", [2], 2), L("Value", [0, 0], "0x0000")]), tlve(0x78, "EAP message", eapChallenge())]);
  const authRespEap = () => G("5GMM: Authentication response (EAP)", [...mm(0x57, "Authentication response"), tlve(0x78, "EAP message", eapResponse())]);
  const smcEap = () => { const t = NAS.smc(false); t.c[t.c.length - 1].c.push(tlve(0x78, "EAP message", eapSuccess())); return t; };

  // ---------------- NGAP additions (TS 38.413) ----------------
  const amf = (c = 0) => ie(10, c, "AMF-UE-NGAP-ID", V.amfId());
  const ran = (c = 0, v) => ie(85, c, "RAN-UE-NGAP-ID", V.ranId(v));
  const NG = {
    initialUE: (nas, cause, causeTxt, extra = []) => ngap(0, 15, 1, [ran(), ie(38, 0, "NAS-PDU", V.nas(nas)), ie(121, 0, "UserLocationInformation", V.uli()), ie(90, 1, "RRCEstablishmentCause", V.enumExt("RRCEstablishmentCause", cause, 4, causeTxt)), ...extra, ie(112, 1, "UEContextRequest", V.enumExt("UEContextRequest", 0, 0, "requested"))], "InitialUEMessage"),
    dlNas: (nas) => ngap(0, 4, 1, [amf(), ran(), ie(38, 0, "NAS-PDU", V.nas(nas))], "DownlinkNASTransport"),
    ulNas: (nas) => ngap(0, 46, 1, [amf(), ran(), ie(38, 0, "NAS-PDU", V.nas(nas)), ie(121, 1, "UserLocationInformation", V.uli())], "UplinkNASTransport"),
    relReq: () => ngap(0, 42, 1, [amf(), ran(), ie(15, 1, "Cause", V.cause(0, 20, 6, "radioNetwork: user-inactivity"))], "UEContextReleaseRequest"),
    relCmd: (grp, val, bitsN, label) => ngap(0, 41, 0, [ie(114, 0, "UE-NGAP-IDs", L("UE-NGAP-IDs", new BW().bits(0, 2).bits(0, 1).bits(0, 1).bits(1, 3).oct(u16(ID.amfId)).bits(0, 2).oct([ID.ranId]).out(), `uE-NGAP-ID-pair: AMF ${ID.amfId}, RAN ${ID.ranId}`)), ie(15, 1, "Cause", V.cause(grp, val, bitsN, label))], "UEContextReleaseCommand"),
    relCpl: () => ngap(1, 41, 0, [amf(1), ran(1)], "UEContextReleaseComplete"),
    icsCxt: (nas) => {
      const tr = CF.puSetupReqTransfer(false); const tb = bytesOf(tr);
      const list = G("PDUSessionResourceSetupListCxtReq", [L("item count / presence bits / PDU session ID", [0x00, 0x00, 0x01], "1 item, PDU session 1"), L("s-NSSAI", new BW().bits(0, 1).bits(0, 1).bits(0, 1).bits(1, 8).out(), "SST 1"), G("pDUSessionResourceSetupRequestTransfer", [L("length", CF.lenDet(tb.length), tb.length), tr])]);
      return ngap(0, 14, 0, [amf(), ran(), ie(28, 0, "GUAMI", V.guami()), ie(71, 0, "PDUSessionResourceSetupListCxtReq", list), ie(0, 0, "AllowedNSSAI", V.allowedNssai()), ie(119, 0, "UESecurityCapabilities", V.ueSecCap()), ie(94, 0, "SecurityKey", V.secKey()), ie(38, 1, "NAS-PDU", V.nas(nas))], "InitialContextSetupRequest");
    },
    icsCxtRes: () => { const l = CF.puSetupListSURes(ID.gnbIp, ID.dlTeid); l.n = "PDUSessionResourceSetupListCxtRes"; return ngap(1, 14, 0, [amf(1), ran(1), ie(72, 1, "PDUSessionResourceSetupListCxtRes", l)], "InitialContextSetupResponse"); },
    modReq: (nas) => {
      const ql = new BW().bits(0, 6).bits(0, 1).bits(0b100, 3).bits(0, 1).bits(2, 6).bits(0, 1).bits(0, 4).bits(0, 2).bits(0, 1).bits(0, 4).bits(0, 1).align().bits(1, 8).bits(0, 1).bits(0, 1).bits(1, 4).bits(0, 1).bits(1, 1).bits(0, 1).bits(0, 1).out();
      const tr = G("PDUSessionResourceModifyRequestTransfer", [L("extension bit + IE count", [0x00, 0x00, 0x01], "1 IE"), ie(135, 0, "QosFlowAddOrModifyRequestList", L("QosFlowAddOrModifyRequestList", ql, "QFI 2, 5QI 1 (conversational voice), ARP 2", [I("Note", "GBR QoS information omitted to keep the example short")]))]);
      const tb = bytesOf(tr), nb = bytesOf(nas);
      const list = G("PDUSessionResourceModifyListModReq", [L("item count / presence bits / PDU session ID", [0x00, 0x40, 0x01], "1 item, NAS present, PDU session 1"), G("nAS-PDU", [L("length", CF.lenDet(nb.length), nb.length), nas]), G("pDUSessionResourceModifyRequestTransfer", [L("length", CF.lenDet(tb.length), tb.length), tr])]);
      return ngap(0, 26, 0, [amf(), ran(), ie(64, 0, "PDUSessionResourceModifyListModReq", list)], "PDUSessionResourceModifyRequest");
    },
    modRes: () => {
      const t = L("PDUSessionResourceModifyResponseTransfer", new BW().bits(0, 1).bits(0b001000, 6).bits(0, 6).bits(0, 1).bits(0, 1).bits(0, 1).bits(2, 6).out(), "QoS flow 2 added");
      return ngap(1, 26, 0, [amf(1), ran(1), ie(65, 1, "PDUSessionResourceModifyListModRes", G("PDUSessionResourceModifyListModRes", [L("item count / presence bits / PDU session ID", [0x00, 0x00, 0x01], "1 item, PDU session 1"), L("length", [t.b.length], t.b.length), t]))], "PDUSessionResourceModifyResponse");
    },
    relSessCmd: (nas) => {
      const t = L("PDUSessionResourceReleaseCommandTransfer", new BW().bits(0, 1).bits(0, 1).bits(2, 3).bits(0, 1).bits(0, 2).out(), "cause nas: normal-release");
      return ngap(0, 28, 0, [amf(), ran(), ie(38, 1, "NAS-PDU", V.nas(nas)), ie(79, 0, "PDUSessionResourceToReleaseListRelCmd", G("PDUSessionResourceToReleaseListRelCmd", [L("item count / presence bits / PDU session ID", [0x00, 0x00, 0x01], "1 item, PDU session 1"), L("length", [t.b.length], t.b.length), t]))], "PDUSessionResourceReleaseCommand");
    },
    relSessRes: () => ngap(1, 28, 0, [amf(1), ran(1), ie(70, 1, "PDUSessionResourceReleasedListRelRes", G("PDUSessionResourceReleasedListRelRes", [L("item count / presence bits / PDU session ID", [0x00, 0x00, 0x01], "1 item, PDU session 1"), L("length", [1], 1), L("PDUSessionResourceReleaseResponseTransfer", [0x00], "empty")]))], "PDUSessionResourceReleaseResponse"),
    nrppa: (dl, name) => { const b = rnd(18); return ngap(0, dl ? 8 : 50, 1, [amf(), ran(), ie(89, 0, "RoutingID", G("RoutingID", [L("length", [2], 2), L("value", [0x00, 0x01], "LMF routing id 1")])), ie(46, 0, "NRPPa-PDU", G("NRPPa-PDU", [L("length", [b.length], b.length), L(name, b, "placeholder", [I("Note", "Placeholder bytes, not a real NRPPa encoding")])]))], dl ? "DownlinkUEAssociatedNRPPaTransport" : "UplinkUEAssociatedNRPPaTransport"); },
    paging: () => ngap(0, 24, 1, [ie(115, 1, "UEPagingIdentity", L("UEPagingIdentity", [...new BW().bits(0, 1).bits(0, 1).bits(0, 1).bits(ID.amfSet, 10).bits(ID.amfPtr, 6).out(), ...u32(ID.tmsi)], "fiveG-S-TMSI")), ie(103, 1, "TAIListForPaging", L("TAIListForPaging", [0x00, ...ID.plmn, ...ID.tac], "TAC 0x000001"))], "Paging"),
  };

  // ---------------- PFCP additions ----------------
  const pie = (type, name, valNode) => { const vb = bytesOf(valNode); return G(name, [L("IE type", u16(type), type), L("IE length", u16(vb.length), vb.length), valNode]); };
  const pgrp = (type, name, kids) => pie(type, name, G("grouped", kids));
  const PF = {
    del: (seid, seq) => CF.pfcp(54, seid, seq, []),
    delRes: (seid, seq) => CF.pfcp(55, seid, seq, [CF.P.cause()]),
    report: () => CF.pfcp(56, 1, 9, [pie(39, "Report Type", L("Value", [0x01], "DLDR (downlink data report)")), pgrp(83, "Downlink Data Report", [pie(56, "PDR ID", L("Value", u16(2), 2))])]),
    reportRes: () => CF.pfcp(57, 0x1001, 9, [CF.P.cause()]),
    buffer: (seq) => CF.pfcp(52, 0x1001, seq, [pgrp(10, "Update FAR 2", [pie(108, "FAR ID", L("Value", u32(2), 2)), pie(44, "Apply Action", L("Value", [0x0c], "BUFF + NOCP (buffer and notify CP)"))])]),
    voice: (seq) => CF.pfcp(52, 0x1001, seq, [pgrp(1, "Create PDR 3", [pie(56, "PDR ID", L("Value", u16(3), 3)), pie(29, "Precedence", L("Value", u32(10), 10)), pgrp(2, "PDI", [pie(20, "Source Interface", L("Value", [0], "Access")), pie(21, "F-TEID", L("Value", [0x01, ...u32(ID.ulTeid), ...ID.upfIp], "UL tunnel")), pie(124, "QFI", L("Value", [2], 2))]), pie(108, "FAR ID", L("Value", u32(1), 1)), pie(109, "QER ID", L("Value", u32(2), 2))]), pgrp(7, "Create QER 2", [pie(109, "QER ID", L("Value", u32(2), 2)), pie(25, "Gate Status", L("Value", [0x00], "UL open, DL open")), pie(124, "QFI", L("Value", [2], 2))])]),
  };

  // ---------------- SIP (RFC 3261, TS 24.229) ----------------
  const DOM = "ims.mnc001.mcc001.3gppnetwork.org";
  const IP = { UE: "10.45.0.2", P: "10.40.0.1", I: "10.40.0.2", S: "10.40.0.3", R: "10.99.0.1" };
  const IMPU = `sip:001010000000001@${DOM}`;
  function sipMsg(start, hdrs, sdp) {
    const body = sdp ? sdp.join("\r\n") + "\r\n" : "";
    const hs = hdrs.slice(); if (sdp) hs.push(["Content-Type", "application/sdp"]); hs.push(["Content-Length", String(str(body).length)]);
    const kids = [L(/^SIP\//.test(start) ? "Status-Line" : "Request-Line", str(start + "\r\n"), start)];
    hs.forEach(([k, v]) => kids.push(L(k, str(`${k}: ${v}\r\n`), v)));
    kids.push(L("End of headers", [13, 10], "CRLF"));
    if (sdp) kids.push(L("SDP body", str(body), `${sdp.length} lines`, sdp.map((x) => I(x.slice(0, 1) + "=", x.slice(2)))));
    return G("SIP: " + start.replace(/ SIP\/2\.0$/, "").replace(/^SIP\/2\.0 /, ""), kids);
  }
  const via = (ip, b) => ["Via", `SIP/2.0/UDP ${ip}:5060;branch=z9hG4bK${b}`];
  const vias = (hops, b) => hops.map((h) => via(IP[h], b + h.toLowerCase()));
  function register(hops, n, auth) {
    return sipMsg(`REGISTER sip:${DOM} SIP/2.0`, [...vias(hops, "reg" + n), ["Max-Forwards", String(71 - hops.length)], ["From", `<${IMPU}>;tag=ue1`], ["To", `<${IMPU}>`], ["Call-ID", "reg-7f3a@10.45.0.2"], ["CSeq", `${n} REGISTER`],
      ["Contact", `<sip:${IP.UE}:5060>;+sip.instance="<urn:gsma:imei:35693803-564380-0>";+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"`], ["Expires", "600000"],
      ["Authorization", auth ? `Digest username="001010000000001@${DOM}",realm="${DOM}",uri="sip:${DOM}",nonce="Q2hhbGxlbmdlUkFORHxBVVRO",algorithm=AKAv1-MD5,response="6629fae49393a05397450978507c4ef1",qop=auth,nc=00000001,cnonce="0a4f113b"` : `Digest username="001010000000001@${DOM}",realm="${DOM}",uri="sip:${DOM}",nonce="",response=""`],
      hops[0] === "UE" && hops.length === 1 ? ["Security-Client", "ipsec-3gpp;alg=hmac-sha-1-96;spi-c=1111;spi-s=2222;port-c=5062;port-s=5064"] : ["Path", `<sip:term@${IP.P};lr>`],
      ["Supported", "path,sec-agree"], ["P-Access-Network-Info", "3GPP-NR-FDD;nrcgi=001010000000101"]]);
  }
  function resp(code, text, hops, cseq, extra = [], sdp) {
    return sipMsg(`SIP/2.0 ${code} ${text}`, [...vias(hops, cseq.replace(/\W/g, "").toLowerCase()), ["From", cseq.includes("REGISTER") ? `<${IMPU}>;tag=ue1` : `<sip:+33612345678@${DOM}>;tag=ue1`], ["To", (cseq.includes("REGISTER") ? `<${IMPU}>` : `<tel:+33698765432>`) + (code >= 180 ? ";tag=rm9" : "")], ["Call-ID", cseq.includes("REGISTER") ? "reg-7f3a@10.45.0.2" : "call-51e9@10.45.0.2"], ["CSeq", cseq], ...extra], sdp);
  }
  const SDP_OFFER = ["v=0", "o=- 3911 3911 IN IP4 10.45.0.2", "s=-", "c=IN IP4 10.45.0.2", "t=0 0", "m=audio 49152 RTP/AVP 96 97", "b=AS:41", "a=rtpmap:96 EVS/16000", "a=rtpmap:97 AMR-WB/16000", "a=curr:qos local none", "a=curr:qos remote none", "a=des:qos mandatory local sendrecv", "a=des:qos optional remote sendrecv", "a=sendrecv"];
  const SDP_ANSWER = ["v=0", "o=- 7720 7720 IN IP4 10.99.0.50", "s=-", "c=IN IP4 10.99.0.50", "t=0 0", "m=audio 50000 RTP/AVP 96", "b=AS:41", "a=rtpmap:96 EVS/16000", "a=curr:qos local sendrecv", "a=curr:qos remote none", "a=des:qos mandatory local sendrecv", "a=des:qos mandatory remote sendrecv", "a=conf:qos remote sendrecv", "a=sendrecv"];
  const invite = (hops) => sipMsg("INVITE tel:+33698765432 SIP/2.0", [...vias(hops, "inv"), ["Max-Forwards", String(71 - hops.length)], ["From", `<sip:+33612345678@${DOM}>;tag=ue1`], ["To", "<tel:+33698765432>"], ["Call-ID", "call-51e9@10.45.0.2"], ["CSeq", "1 INVITE"], ["Contact", `<sip:${IP.UE}:5060>;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"`], ["P-Preferred-Service", "urn:urn-7:3gpp-service.ims.icsi.mmtel"], ["Supported", "100rel,precondition,timer"], ["Accept-Contact", "*;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\""], ["P-Access-Network-Info", "3GPP-NR-FDD;nrcgi=001010000000101"]], SDP_OFFER);
  const ack = (hops) => sipMsg("ACK sip:+33698765432@10.99.0.50:5060 SIP/2.0", [...vias(hops, "ack"), ["Max-Forwards", "70"], ["From", `<sip:+33612345678@${DOM}>;tag=ue1`], ["To", "<tel:+33698765432>;tag=rm9"], ["Call-ID", "call-51e9@10.45.0.2"], ["CSeq", "1 ACK"]]);
  const dia = (name, fields) => act(`Diameter Cx: ${name}`, fields);

  // ---------------- shared fragments ----------------
  const rrcSetup = (cause) => [
    { f: "UE", t: "gNB", p: "RRC", m: "RRCSetupRequest", i: "Uu", d: "", ntn: "Over NTN: PRACH with GNSS-based TA and Doppler pre-compensation (SIB19).", enc: () => rrc("RRCSetupRequest", [["ue-Identity", "ng-5G-S-TMSI-Part1"], ["establishmentCause", cause]]) },
    { f: "gNB", t: "UE", p: "RRC", m: "RRCSetup", i: "Uu", d: "", enc: () => rrc("RRCSetup", [["radioBearerConfig", "SRB1"]]) },
  ];
  const smUpd = (body, m, d) => ({ f: "AMF", t: "SMF", p: "SBI", m: m || "Nsmf_PDUSession_UpdateSMContext", i: "N11", d: d || "", enc: () => sbi("AMF", "SMF", { service: "Nsmf_PDUSession", method: "POST", path: "/nsmf-pdusession/v1/sm-contexts/sm-1/modify", body }) });
  const smOk = (body, m) => ({ f: "SMF", t: "AMF", p: "SBI", m: m || "200 OK", i: "N11", d: "", enc: () => sbi("SMF", "AMF", { service: "Nsmf_PDUSession", status: body ? 200 : 204, body }) });
  const asSec = () => [
    { f: "gNB", t: "UE", p: "RRC", m: "SecurityModeCommand (AS)", i: "Uu", d: "", enc: () => rrc("SecurityModeCommand", [["cipheringAlgorithm", "nea2"], ["integrityProtAlgorithm", "nia2"]]) },
    { f: "UE", t: "gNB", p: "RRC", m: "SecurityModeComplete", i: "Uu", d: "", enc: () => rrc("SecurityModeComplete", []) },
  ];
  function qosMod(trigger) {
    return [
      { f: "PCF", t: "SMF", p: "SBI", m: "Npcf_SMPolicyControl_UpdateNotify (new PCC rule, 5QI 1)", i: "N7", d: trigger === "vonr" ? "PCF turns the P-CSCF media description into a PCC rule for a voice GBR flow." : "PCF pushes a new PCC rule (for example after an AF request), which needs a dedicated GBR flow.", ref: "TS 29.512 §4.2.4", enc: () => sbi("PCF", "SMF", { service: "Npcf_SMPolicyControl", method: "POST", path: "/nsmf-cb/v1/sm-policies/smp-1/update", body: { smPolicyDecision: { pccRules: { "voice-1": { pccRuleId: "voice-1", flowInfos: [{ flowDescription: "permit out 17 from 10.99.0.50 50000 to 10.45.0.2 49152" }], refQosData: ["qos-voice"] } }, qosDecs: { "qos-voice": { qosId: "qos-voice", "5qi": 1, gbrUl: "41 Kbps", gbrDl: "41 Kbps", maxbrUl: "41 Kbps", maxbrDl: "41 Kbps", arp: { priorityLevel: 2, preemptCap: "MAY_PREEMPT", preemptVuln: "NOT_PREEMPTABLE" } } } } } }) },
      { f: "SMF", t: "PCF", p: "SBI", m: "204 No Content", i: "N7", d: "", enc: () => sbi("SMF", "PCF", { service: "Npcf_SMPolicyControl", status: 204 }) },
      { f: "SMF", t: "UPF", p: "PFCP", m: "PFCP Session Modification Request (PDR/QER for QFI 2)", i: "N4", d: "UPF gets a PDR that maps the voice packets to QFI 2 and a QER that gates and polices them.", enc: () => pf("SMF", "UPF", PF.voice(5)) },
      { f: "UPF", t: "SMF", p: "PFCP", m: "PFCP Session Modification Response", i: "N4", d: "", enc: () => pf("UPF", "SMF", CF.pfcp(53, 1, 5, [CF.P.cause()])) },
      { f: "SMF", t: "AMF", p: "SBI", m: "Namf_Communication_N1N2MessageTransfer (modification)", i: "N11", d: "N1 = PDU Session Modification Command, N2 = PDUSessionResourceModifyRequestTransfer.", enc: () => sbi("SMF", "AMF", { service: "Namf_Communication", method: "POST", path: `/namf-comm/v1/ue-contexts/${SUPI}/n1-n2-messages`, body: { n1MessageContainer: { n1MessageClass: "SM", n1MessageContent: { contentId: "n1" } }, n2InfoContainer: { n2InformationClass: "SM", smInfo: { pduSessionId: 1, n2InfoContent: { ngapIeType: "PDU_RES_MOD_REQ", ngapData: { contentId: "n2" } } } }, pduSessionId: 1 }, note: "multipart/related in reality" }) },
      { f: "AMF", t: "SMF", p: "SBI", m: "200 OK", i: "N11", d: "", enc: () => sbi("AMF", "SMF", { service: "Namf_Communication", status: 200, body: { cause: "N1_N2_TRANSFER_INITIATED" } }) },
      { f: "AMF", t: "gNB", p: "NGAP", m: "PDUSessionResourceModifyRequest [PDU session modification command]", i: "N2", d: "", ref: "TS 38.413 §8.2.3", enc: () => n2("AMF", "gNB", NG.modReq(dlNas(1, N.modCmd()))) },
      { f: "gNB", t: "UE", p: "RRC", m: "RRCReconfiguration [modification command]", i: "Uu", d: "gNB adds a DRB for QFI 2 (RLC UM, ROHC for voice) and passes the NAS command.", enc: () => rrc("RRCReconfiguration", [["drb-ToAddModList", "DRB2 for QFI 2, RLC UM"], ["pdcp-Config.headerCompression", "rohc profile 0x0001 (RTP)"]], dlNas(1, N.modCmd())) },
      { f: "UE", t: "gNB", p: "RRC", m: "RRCReconfigurationComplete", i: "Uu", d: "", enc: () => rrc("RRCReconfigurationComplete", []) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "PDUSessionResourceModifyResponse", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.modRes()) },
      smUpd({ n2SmInfo: { contentId: "n2" }, n2SmInfoType: "PDU_RES_MOD_RSP" }, "Nsmf_PDUSession_UpdateSMContext (N2 response)"),
      smOk({ upCnxState: "ACTIVATED" }),
      { f: "UE", t: "gNB", p: "RRC", m: "ULInformationTransfer [modification complete]", i: "Uu", d: "", enc: () => rrc("ULInformationTransfer", [], ulNas(1, N.modCpl())) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "UplinkNASTransport [modification complete]", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.ulNas(ulNas(1, N.modCpl()))) },
      smUpd({ n1SmMsg: { contentId: "n1" } }, "Nsmf_PDUSession_UpdateSMContext (N1 complete)"),
      smOk({ upCnxState: "ACTIVATED" }),
    ];
  }
  const releaseToIdle = (cg, cv, cb, ctext) => [
    { f: "AMF", t: "gNB", p: "NGAP", m: "UEContextReleaseCommand", i: "N2", d: "", enc: () => n2("AMF", "gNB", NG.relCmd(cg, cv, cb, ctext)) },
    { f: "gNB", t: "UE", p: "RRC", m: "RRCRelease", i: "Uu", d: "", enc: () => rrc("RRCRelease", [["releaseCause", "other"]]) },
    { f: "gNB", t: "AMF", p: "NGAP", m: "UEContextReleaseComplete", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.relCpl()) },
  ];
  const smRelease = () => [
    { f: "AMF", t: "SMF", p: "SBI", m: "Nsmf_PDUSession_ReleaseSMContext", i: "N11", d: "", ref: "TS 29.502 §5.2.2.4", enc: () => sbi("AMF", "SMF", { service: "Nsmf_PDUSession", method: "POST", path: "/nsmf-pdusession/v1/sm-contexts/sm-1/release", body: { cause: "REL_DUE_TO_DEREGISTRATION" } }) },
    { f: "SMF", t: "UPF", p: "PFCP", m: "PFCP Session Deletion Request", i: "N4", d: "", enc: () => pf("SMF", "UPF", PF.del(0x1001, 20)) },
    { f: "UPF", t: "SMF", p: "PFCP", m: "PFCP Session Deletion Response", i: "N4", d: "", enc: () => pf("UPF", "SMF", PF.delRes(1, 20)) },
    { f: "SMF", t: "AMF", p: "SBI", m: "204 No Content", i: "N11", d: "", enc: () => sbi("SMF", "AMF", { service: "Nsmf_PDUSession", status: 204 }) },
    { f: "AMF", t: "PCF", p: "SBI", m: "Npcf_AMPolicyControl_Delete", i: "N15", d: "", enc: () => sbi("AMF", "PCF", { service: "Npcf_AMPolicyControl", method: "DELETE", path: "/npcf-am-policy-control/v1/policies/pol-1" }) },
    { f: "PCF", t: "AMF", p: "SBI", m: "204 No Content", i: "N15", d: "", enc: () => sbi("PCF", "AMF", { service: "Npcf_AMPolicyControl", status: 204 }) },
  ];

  const NEW = [];
  // ---------- UE-initiated deregistration ----------
  NEW.push({ id: "dereg-ue", title: "Deregistration (UE-initiated)", ref: "TS 23.502 §4.2.2.3.2", short: "Detach, session release, context release",
    summary: "The UE leaves the network (here a normal deregistration, not switch-off). The AMF releases the UE's PDU sessions and AM policy, confirms with Deregistration Accept and releases the N2 context.",
    steps: () => [
      { f: "UE", t: "gNB", p: "RRC", m: "ULInformationTransfer [Deregistration request]", i: "Uu", d: "De-registration type: normal, 3GPP access, 5G-GUTI as identity.", ref: "TS 24.501 §5.5.2.2", enc: () => rrc("ULInformationTransfer", [], N.deregUeOrig(false)) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "UplinkNASTransport [Deregistration request]", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.ulNas(N.deregUeOrig(false))) },
      ...smRelease(),
      { f: "AMF", t: "gNB", p: "NGAP", m: "DownlinkNASTransport [Deregistration accept]", i: "N2", d: "Not sent when the UE deregistered with switch off.", enc: () => n2("AMF", "gNB", NG.dlNas(N.deregAccUeOrig())) },
      { f: "gNB", t: "UE", p: "RRC", m: "DLInformationTransfer [Deregistration accept]", i: "Uu", d: "", enc: () => rrc("DLInformationTransfer", [], N.deregAccUeOrig()) },
      ...releaseToIdle(2, 2, 2, "nas: deregister"),
    ] });
  // ---------- Network-initiated deregistration ----------
  NEW.push({ id: "dereg-nw", title: "Deregistration (network-initiated)", ref: "TS 23.502 §4.2.2.3.3", short: "UDM withdraws the subscription",
    summary: "The UDM tells the AMF the subscription was withdrawn. The AMF sends Deregistration Request (UE terminated) with a 5GMM cause, releases the sessions and unsubscribes from the UDM.",
    steps: () => [
      { f: "UDM", t: "AMF", p: "SBI", m: "Nudm_UECM_DeregistrationNotification", i: "N8", d: "Sent to the deregCallbackUri the AMF gave at registration.", ref: "TS 29.503 §5.3.2.2.3", enc: () => sbi("UDM", "AMF", { service: "Nudm_UECM", method: "POST", path: "/namf-callback/v1/dereg", body: { deregReason: "SUBSCRIPTION_WITHDRAWN", accessType: "3GPP_ACCESS" } }) },
      { f: "AMF", t: "UDM", p: "SBI", m: "204 No Content", i: "N8", d: "", enc: () => sbi("AMF", "UDM", { service: "Nudm_UECM", status: 204 }) },
      { f: "AMF", t: "gNB", p: "NGAP", m: "DownlinkNASTransport [Deregistration request (UE terminated)]", i: "N2", d: "Cause #7 “5GS services not allowed”, re-registration not required. If the UE is idle the AMF pages first.", ref: "TS 24.501 §5.5.2.3", enc: () => n2("AMF", "gNB", NG.dlNas(N.deregUeTerm())) },
      { f: "gNB", t: "UE", p: "RRC", m: "DLInformationTransfer [Deregistration request]", i: "Uu", d: "", enc: () => rrc("DLInformationTransfer", [], N.deregUeTerm()) },
      ...smRelease(),
      { f: "UE", t: "gNB", p: "RRC", m: "ULInformationTransfer [Deregistration accept]", i: "Uu", d: "", enc: () => rrc("ULInformationTransfer", [], N.deregAccUeTerm()) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "UplinkNASTransport [Deregistration accept]", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.ulNas(N.deregAccUeTerm())) },
      { f: "AMF", t: "UDM", p: "SBI", m: "Nudm_SDM_Unsubscribe", i: "N8", d: "", enc: () => sbi("AMF", "UDM", { service: "Nudm_SDM", method: "DELETE", path: `/nudm-sdm/v2/${SUPI}/sdm-subscriptions/sub-1` }) },
      { f: "UDM", t: "AMF", p: "SBI", m: "204 No Content", i: "N8", d: "", enc: () => sbi("UDM", "AMF", { service: "Nudm_SDM", status: 204 }) },
      ...releaseToIdle(2, 2, 2, "nas: deregister"),
    ] });
  // ---------- AN release ----------
  NEW.push({ id: "an-release", title: "AN release (to idle)", ref: "TS 23.502 §4.2.6", short: "User inactivity, N3 tunnels deactivated",
    summary: "The gNB sees no traffic and asks the AMF to release the UE. The UE goes to CM-IDLE, the SMF deactivates the user plane and the UPF starts buffering downlink data.",
    steps: () => [
      { f: "gNB", t: "AMF", p: "NGAP", m: "UEContextReleaseRequest (user inactivity)", i: "N2", d: "", ref: "TS 38.413 §8.3.2", enc: () => n2("gNB", "AMF", NG.relReq()) },
      ...releaseToIdle(0, 20, 6, "radioNetwork: user-inactivity"),
      smUpd({ upCnxState: "DEACTIVATED", cause: "REL_DUE_TO_UE_INACTIVITY" }, "Nsmf_PDUSession_UpdateSMContext (deactivate)"),
      { f: "SMF", t: "UPF", p: "PFCP", m: "PFCP Session Modification Request (buffer DL)", i: "N4", d: "DL FAR switched to buffer + notify, so the next downlink packet triggers paging.", enc: () => pf("SMF", "UPF", PF.buffer(7)) },
      { f: "UPF", t: "SMF", p: "PFCP", m: "PFCP Session Modification Response", i: "N4", d: "", enc: () => pf("UPF", "SMF", CF.pfcp(53, 1, 7, [CF.P.cause()])) },
      smOk({ upCnxState: "DEACTIVATED" }),
    ] });
  // ---------- UE-triggered service request ----------
  NEW.push({ id: "sr-ue", title: "Service request (UE-triggered)", ref: "TS 23.502 §4.2.3.2", short: "Idle UE has uplink data, user plane reactivated",
    summary: "An idle UE has uplink data. It sends a Service Request with Uplink data status; the AMF asks the SMF to reactivate the PDU session and sets up the gNB context and N3 tunnels in one Initial Context Setup.",
    steps: () => [
      ...rrcSetup("mo-Data"),
      { f: "UE", t: "gNB", p: "RRC", m: "RRCSetupComplete [Service request: data]", i: "Uu", d: "Service type data, Uplink data status marks PDU session 1.", ref: "TS 24.501 §5.6.1", enc: () => rrc("RRCSetupComplete", [["ng-5G-S-TMSI-Part2", "…"]], N.srData()) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "InitialUEMessage [Service request]", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.initialUE(N.srData(), 4, "mo-Data", [ie(26, 1, "FiveG-S-TMSI", V.fiveGSTmsi())])) },
      smUpd({ upCnxState: "ACTIVATING" }, "Nsmf_PDUSession_UpdateSMContext (activate UP)"),
      smOk({ upCnxState: "ACTIVATING", n2SmInfoType: "PDU_RES_SETUP_REQ", n2SmInfo: { contentId: "n2" } }, "200 OK (N2 SM info: UPF tunnel)"),
      { f: "AMF", t: "gNB", p: "NGAP", m: "InitialContextSetupRequest [Service accept]", i: "N2", d: "Carries the PDU session resource setup list so the DRB and N3 tunnel come up together.", enc: () => n2("AMF", "gNB", NG.icsCxt(N.saData())) },
      ...asSec(),
      { f: "gNB", t: "UE", p: "RRC", m: "RRCReconfiguration [Service accept]", i: "Uu", d: "", enc: () => rrc("RRCReconfiguration", [["drb-ToAddModList", "DRB1 (QFI 1)"]], N.saData()) },
      { f: "UE", t: "gNB", p: "RRC", m: "RRCReconfigurationComplete", i: "Uu", d: "Uplink data can flow now.", enc: () => rrc("RRCReconfigurationComplete", []) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "InitialContextSetupResponse", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.icsCxtRes()) },
      smUpd({ n2SmInfo: { contentId: "n2" }, n2SmInfoType: "PDU_RES_SETUP_RSP" }, "Nsmf_PDUSession_UpdateSMContext (gNB tunnel)"),
      { f: "SMF", t: "UPF", p: "PFCP", m: "PFCP Session Modification Request (forward DL)", i: "N4", d: "", enc: () => pf("SMF", "UPF", CF.pfcp(52, 0x1001, 8, [CF.P.updateFar(2, ID.gnbIp, ID.dlTeid)])) },
      { f: "UPF", t: "SMF", p: "PFCP", m: "PFCP Session Modification Response", i: "N4", d: "", enc: () => pf("UPF", "SMF", CF.pfcp(53, 1, 8, [CF.P.cause()])) },
      smOk({ upCnxState: "ACTIVATED" }),
    ] });
  // ---------- Network-triggered service request ----------
  NEW.push({ id: "sr-nw", title: "Service request (network-triggered)", ref: "TS 23.502 §4.2.3.3", short: "Downlink data, PFCP report, paging",
    summary: "Downlink data reaches the UPF for an idle UE. The UPF buffers it and reports to the SMF, the SMF asks the AMF to reach the UE, the AMF pages, and the UE answers with a Service Request.",
    steps: () => [
      { f: "UPF", t: "UPF", p: "NAS", m: "Downlink packet arrives, buffered", i: "local", d: "DL FAR is in BUFF + NOCP since the AN release.", enc: () => act("UPF", [["FAR 2", "BUFF + NOCP"], ["Action", "buffer packet, notify SMF"]]) },
      { f: "UPF", t: "SMF", p: "PFCP", m: "PFCP Session Report Request (DLDR)", i: "N4", d: "", ref: "TS 29.244 §7.5.8", enc: () => pf("UPF", "SMF", PF.report()) },
      { f: "SMF", t: "UPF", p: "PFCP", m: "PFCP Session Report Response", i: "N4", d: "", enc: () => pf("SMF", "UPF", PF.reportRes()) },
      { f: "SMF", t: "AMF", p: "SBI", m: "Namf_Communication_N1N2MessageTransfer (N2 only)", i: "N11", d: "", enc: () => sbi("SMF", "AMF", { service: "Namf_Communication", method: "POST", path: `/namf-comm/v1/ue-contexts/${SUPI}/n1-n2-messages`, body: { n2InfoContainer: { n2InformationClass: "SM", smInfo: { pduSessionId: 1, n2InfoContent: { ngapIeType: "PDU_RES_SETUP_REQ", ngapData: { contentId: "n2" } } } }, pduSessionId: 1, arp: { priorityLevel: 15 }, "5qi": 9 } }) },
      { f: "AMF", t: "SMF", p: "SBI", m: "202 Accepted (ATTEMPTING_TO_REACH_UE)", i: "N11", d: "", enc: () => sbi("AMF", "SMF", { service: "Namf_Communication", status: 202, body: { cause: "ATTEMPTING_TO_REACH_UE" } }) },
      { f: "AMF", t: "gNB", p: "NGAP", m: "Paging", i: "N2", d: "", ntn: "With NTN the AMF pages the cells that currently cover the UE's earth-fixed tracking area.", enc: () => n2("AMF", "gNB", NG.paging()) },
      { f: "gNB", t: "UE", p: "RRC", m: "Paging (PCCH)", i: "Uu", d: "", enc: () => rrc("Paging", [["pagingRecordList", "ng-5G-S-TMSI"]]) },
      ...rrcSetup("mt-Access"),
      { f: "UE", t: "gNB", p: "RRC", m: "RRCSetupComplete [Service request: mobile terminated]", i: "Uu", d: "", enc: () => rrc("RRCSetupComplete", [], NAS.serviceRequest()) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "InitialUEMessage [Service request]", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.initialUE(NAS.serviceRequest(), 2, "mt-Access", [ie(26, 1, "FiveG-S-TMSI", V.fiveGSTmsi())])) },
      { f: "AMF", t: "gNB", p: "NGAP", m: "InitialContextSetupRequest [Service accept]", i: "N2", d: "", enc: () => n2("AMF", "gNB", NG.icsCxt(N.saData())) },
      ...asSec(),
      { f: "gNB", t: "UE", p: "RRC", m: "RRCReconfiguration [Service accept]", i: "Uu", d: "", enc: () => rrc("RRCReconfiguration", [["drb-ToAddModList", "DRB1"]], N.saData()) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "InitialContextSetupResponse", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.icsCxtRes()) },
      smUpd({ n2SmInfo: { contentId: "n2" }, n2SmInfoType: "PDU_RES_SETUP_RSP" }, "Nsmf_PDUSession_UpdateSMContext (gNB tunnel)"),
      { f: "SMF", t: "UPF", p: "PFCP", m: "PFCP Session Modification Request (forward DL)", i: "N4", d: "", enc: () => pf("SMF", "UPF", CF.pfcp(52, 0x1001, 10, [CF.P.updateFar(2, ID.gnbIp, ID.dlTeid)])) },
      { f: "UPF", t: "SMF", p: "PFCP", m: "PFCP Session Modification Response", i: "N4", d: "", enc: () => pf("UPF", "SMF", CF.pfcp(53, 1, 10, [CF.P.cause()])) },
      smOk({ upCnxState: "ACTIVATED" }),
      { f: "UPF", t: "gNB", p: "GTP-U", m: "Buffered downlink data delivered", i: "N3", d: "", enc: () => act("GTP-U G-PDU", [["TEID", "0x00000002"], ["QFI", 1]]) },
    ] });
  // ---------- PDU session modification ----------
  NEW.push({ id: "pdu-mod", title: "PDU session modification (QoS)", ref: "TS 23.502 §4.3.3.2", short: "Network-requested GBR flow",
    summary: "The PCF installs a new PCC rule that needs a guaranteed bit rate flow. The SMF programs the UPF, then sends a PDU Session Modification Command to the UE and a modify request to the gNB, which adds a DRB.",
    steps: () => qosMod("pcf") });
  // ---------- PDU session release ----------
  NEW.push({ id: "pdu-rel", title: "PDU session release", ref: "TS 23.502 §4.3.4.2", short: "UE-requested, N4 deletion, resource release",
    summary: "The UE asks to release PDU session 1. The SMF deletes the N4 session and the SM policy, and the AMF releases the radio resources while the UE receives the Release Command.",
    steps: () => [
      { f: "UE", t: "gNB", p: "RRC", m: "ULInformationTransfer [PDU session release request]", i: "Uu", d: "", ref: "TS 24.501 §6.4.3", enc: () => rrc("ULInformationTransfer", [], ulNas(1, N.relReq())) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "UplinkNASTransport [release request]", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.ulNas(ulNas(1, N.relReq()))) },
      smUpd({ n1SmMsg: { contentId: "n1" } }, "Nsmf_PDUSession_UpdateSMContext (N1 release request)"),
      { f: "SMF", t: "UPF", p: "PFCP", m: "PFCP Session Deletion Request", i: "N4", d: "", enc: () => pf("SMF", "UPF", PF.del(0x1001, 11)) },
      { f: "UPF", t: "SMF", p: "PFCP", m: "PFCP Session Deletion Response", i: "N4", d: "Includes usage reports for charging.", enc: () => pf("UPF", "SMF", PF.delRes(1, 11)) },
      { f: "SMF", t: "PCF", p: "SBI", m: "Npcf_SMPolicyControl_Delete", i: "N7", d: "", enc: () => sbi("SMF", "PCF", { service: "Npcf_SMPolicyControl", method: "POST", path: "/npcf-smpolicycontrol/v1/sm-policies/smp-1/delete", body: {} }) },
      { f: "PCF", t: "SMF", p: "SBI", m: "204 No Content", i: "N7", d: "", enc: () => sbi("PCF", "SMF", { service: "Npcf_SMPolicyControl", status: 204 }) },
      smOk({ n1SmMsg: { contentId: "n1" }, n2SmInfo: { contentId: "n2" }, n2SmInfoType: "PDU_RES_REL_CMD" }, "200 OK (N1 release command + N2 release)"),
      { f: "AMF", t: "gNB", p: "NGAP", m: "PDUSessionResourceReleaseCommand [release command]", i: "N2", d: "", ref: "TS 38.413 §8.2.2", enc: () => n2("AMF", "gNB", NG.relSessCmd(dlNas(1, N.relCmd()))) },
      { f: "gNB", t: "UE", p: "RRC", m: "RRCReconfiguration [release command]", i: "Uu", d: "DRB1 released.", enc: () => rrc("RRCReconfiguration", [["drb-ToReleaseList", "DRB1"]], dlNas(1, N.relCmd())) },
      { f: "UE", t: "gNB", p: "RRC", m: "RRCReconfigurationComplete", i: "Uu", d: "", enc: () => rrc("RRCReconfigurationComplete", []) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "PDUSessionResourceReleaseResponse", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.relSessRes()) },
      smUpd({ n2SmInfo: { contentId: "n2" }, n2SmInfoType: "PDU_RES_REL_RSP" }, "Nsmf_PDUSession_UpdateSMContext (N2 release response)"),
      smOk(null, "204 No Content"),
      { f: "UE", t: "gNB", p: "RRC", m: "ULInformationTransfer [PDU session release complete]", i: "Uu", d: "", enc: () => rrc("ULInformationTransfer", [], ulNas(1, N.relCpl())) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "UplinkNASTransport [release complete]", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.ulNas(ulNas(1, N.relCpl()))) },
      smUpd({ n1SmMsg: { contentId: "n1" } }, "Nsmf_PDUSession_UpdateSMContext (N1 release complete)"),
      smOk(null, "204 No Content"),
      { f: "SMF", t: "UDM", p: "SBI", m: "Nudm_UECM_Deregistration (SMF)", i: "N10", d: "", enc: () => sbi("SMF", "UDM", { service: "Nudm_UECM", method: "DELETE", path: `/nudm-uecm/v1/${SUPI}/registrations/smf-registrations/1` }) },
      { f: "UDM", t: "SMF", p: "SBI", m: "204 No Content", i: "N10", d: "", enc: () => sbi("UDM", "SMF", { service: "Nudm_UECM", status: 204 }) },
      { f: "SMF", t: "AMF", p: "SBI", m: "Nsmf_PDUSession_SMContextStatusNotify (RELEASED)", i: "N11", d: "", enc: () => sbi("SMF", "AMF", { service: "Nsmf_PDUSession", method: "POST", path: "/nsmf-cb/1", body: { statusInfo: { resourceStatus: "RELEASED" } } }) },
      { f: "AMF", t: "SMF", p: "SBI", m: "204 No Content", i: "N11", d: "", enc: () => sbi("AMF", "SMF", { service: "Nsmf_PDUSession", status: 204 }) },
    ] });
  // ---------- Slice selection ----------
  NEW.push({ id: "slice", title: "Network slice selection", ref: "TS 23.502 §4.2.2.2.3, TS 29.531", short: "NSSF picks allowed NSSAI, rejected S-NSSAI",
    summary: "The UE asks for eMBB (SST 1) and URLLC (SST 2). The AMF checks the subscription with the UDM and asks the NSSF which slices are available in this tracking area. SST 2 is rejected for this registration area, and the AMF then discovers an SMF for the allowed slice via the NRF.",
    guess: "This flow keeps the same AMF. If the NSSF returned another AMF set, the AMF would reroute the registration (AMF reallocation); that branch is not shown.",
    steps: () => {
      const rr = () => { const t = NAS.regRequest("initial"); const k = t.c.findIndex((c) => c.n === "Requested NSSAI"); t.c[k] = G("Requested NSSAI", [L("IEI", [0x2f]), L("Length", [4], 4), L("S-NSSAI 1", [0x01, 0x01], "SST 1 (eMBB)"), L("S-NSSAI 2", [0x01, 0x02], "SST 2 (URLLC)")]); return t; };
      const ra = () => { const t = NAS.regAccept({}); t.c.push(G("Rejected NSSAI", [L("IEI", [0x11]), L("Length", [2], 2), L("Rejected S-NSSAI", [0x11, 0x02], "SST 2, cause 1: not available in the current registration area")])); return prot(t); };
      return [
        ...rrcSetup("mo-Signalling"),
        { f: "UE", t: "gNB", p: "RRC", m: "RRCSetupComplete [Registration request: requested NSSAI]", i: "Uu", d: "Requested NSSAI = SST 1 + SST 2.", enc: () => rrc("RRCSetupComplete", [["s-NSSAI-List", "SST 1, SST 2 (used by gNB for AMF selection)"]], rr()) },
        { f: "gNB", t: "AMF", p: "NGAP", m: "InitialUEMessage [Registration request]", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.initialUE(rr(), 3, "mo-Signalling")) },
        { f: "AMF", t: "AMF", p: "NAS", m: "Authentication and NAS security (see Initial registration)", i: "local", d: "", enc: () => act("Collapsed", [["5G-AKA", "as in Initial registration"]]) },
        { f: "AMF", t: "UDM", p: "SBI", m: "Nudm_SDM_Get (nssai)", i: "N8", d: "", enc: () => sbi("AMF", "UDM", { service: "Nudm_SDM", method: "GET", path: `/nudm-sdm/v2/${SUPI}/nssai` }) },
        { f: "UDM", t: "AMF", p: "SBI", m: "200 OK (subscribed S-NSSAIs)", i: "N8", d: "", enc: () => sbi("UDM", "AMF", { service: "Nudm_SDM", status: 200, body: { defaultSingleNssais: [{ sst: 1 }], singleNssais: [{ sst: 2 }] } }) },
        { f: "AMF", t: "NSSF", p: "SBI", m: "Nnssf_NSSelection_Get (registration)", i: "N22", d: "Requested + subscribed S-NSSAIs and the UE's TAI.", ref: "TS 29.531 §5.2.2.2", enc: () => sbi("AMF", "NSSF", { service: "Nnssf_NSSelection", method: "GET", path: "/nnssf-nsselection/v2/network-slice-information?nf-type=AMF&nf-id=a1f00001-0000-4000-8000-000000000001&slice-info-request-for-registration=%7B%22requestedNssai%22%3A%5B%7B%22sst%22%3A1%7D%2C%7B%22sst%22%3A2%7D%5D%7D&tai=%7B%22tac%22%3A%22000001%22%7D" }) },
        { f: "NSSF", t: "AMF", p: "SBI", m: "200 OK (AuthorizedNetworkSliceInfo)", i: "N22", d: "", enc: () => sbi("NSSF", "AMF", { service: "Nnssf_NSSelection", status: 200, body: { allowedNssaiList: [{ allowedSnssaiList: [{ allowedSnssai: { sst: 1 } }], accessType: "3GPP_ACCESS" }], rejectedNssaiInTa: [{ sst: 2 }] } }) },
        { f: "AMF", t: "gNB", p: "NGAP", m: "InitialContextSetupRequest [Registration accept: allowed + rejected NSSAI]", i: "N2", d: "Allowed NSSAI SST 1; rejected NSSAI SST 2 with cause “not available in the current registration area”.", enc: () => n2("AMF", "gNB", NG.icsCxt ? ngap(0, 14, 0, [amf(), ran(), ie(28, 0, "GUAMI", V.guami()), ie(0, 0, "AllowedNSSAI", V.allowedNssai()), ie(119, 0, "UESecurityCapabilities", V.ueSecCap()), ie(94, 0, "SecurityKey", V.secKey()), ie(38, 1, "NAS-PDU", V.nas(ra()))], "InitialContextSetupRequest") : null) },
        { f: "gNB", t: "UE", p: "RRC", m: "RRCReconfiguration [Registration accept]", i: "Uu", d: "", enc: () => rrc("RRCReconfiguration", [], ra()) },
        { f: "gNB", t: "AMF", p: "NGAP", m: "InitialContextSetupResponse", i: "N2", d: "", enc: () => n2("gNB", "AMF", ngap(1, 14, 0, [amf(1), ran(1)], "InitialContextSetupResponse")) },
        { f: "AMF", t: "NRF", p: "SBI", m: "Nnrf_NFDiscovery (SMF for SST 1, DNN internet)", i: "Nnrf", d: "Later, at PDU session setup, the AMF finds an SMF that serves the allowed slice.", ref: "TS 29.510 §5.3.2.2", enc: () => sbi("AMF", "NRF", { service: "Nnrf_NFDiscovery", method: "GET", path: "/nnrf-disc/v1/nf-instances?target-nf-type=SMF&requester-nf-type=AMF&snssais=%5B%7B%22sst%22%3A1%7D%5D&dnn=internet" }) },
        { f: "NRF", t: "AMF", p: "SBI", m: "200 OK (SearchResult)", i: "Nnrf", d: "", enc: () => sbi("NRF", "AMF", { service: "Nnrf_NFDiscovery", status: 200, body: { validityPeriod: 3600, nfInstances: [{ nfInstanceId: "5f000002-0000-4000-8000-000000000002", nfType: "SMF", nfStatus: "REGISTERED", sNssais: [{ sst: 1 }], ipv4Addresses: ["10.20.0.2"] }] } }) },
      ];
    } });
  // ---------- UE configuration update ----------
  NEW.push({ id: "cfg-update", title: "UE configuration update", ref: "TS 23.502 §4.2.4.2, TS 24.501 §5.4.4", short: "New 5G-GUTI and allowed NSSAI pushed to the UE",
    summary: "The UDM changes the subscribed slices. The AMF updates the UE with a Configuration Update Command (new 5G-GUTI, new allowed NSSAI) and asks for an acknowledgement.",
    steps: () => [
      { f: "UDM", t: "AMF", p: "SBI", m: "Nudm_SDM_Notification (nssai changed)", i: "N8", d: "", enc: () => sbi("UDM", "AMF", { service: "Nudm_SDM", method: "POST", path: "/namf-callback/v1/sdm-notify", body: { notifyItems: [{ resourceId: `/nudm-sdm/v2/${SUPI}/am-data`, changes: [{ op: "REPLACE", path: "/nssai/singleNssais", newValue: [{ sst: 1 }, { sst: 2 }] }] }] } }) },
      { f: "AMF", t: "UDM", p: "SBI", m: "204 No Content", i: "N8", d: "", enc: () => sbi("AMF", "UDM", { service: "Nudm_SDM", status: 204 }) },
      { f: "AMF", t: "gNB", p: "NGAP", m: "DownlinkNASTransport [Configuration update command]", i: "N2", d: "Acknowledgement requested; new 5G-GUTI and allowed NSSAI.", enc: () => n2("AMF", "gNB", NG.dlNas(N.cuc())) },
      { f: "gNB", t: "UE", p: "RRC", m: "DLInformationTransfer [Configuration update command]", i: "Uu", d: "", enc: () => rrc("DLInformationTransfer", [], N.cuc()) },
      { f: "UE", t: "gNB", p: "RRC", m: "ULInformationTransfer [Configuration update complete]", i: "Uu", d: "", enc: () => rrc("ULInformationTransfer", [], N.cucComplete()) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "UplinkNASTransport [Configuration update complete]", i: "N2", d: "AMF can now forget the old 5G-GUTI.", enc: () => n2("gNB", "AMF", NG.ulNas(N.cucComplete())) },
    ] });
  // ---------- EAP-AKA' ----------
  NEW.push({ id: "eap-aka", title: "Authentication (EAP-AKA')", ref: "TS 33.501 §6.1.3.1, RFC 9048", short: "EAP-based primary authentication",
    summary: "The alternative to 5G-AKA. The UDM picks EAP-AKA', the AUSF runs the EAP exchange through the AMF, and EAP-Success reaches the UE inside the NAS Security Mode Command.",
    steps: () => [
      { f: "gNB", t: "AMF", p: "NGAP", m: "InitialUEMessage [Registration request]", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.initialUE(NAS.regRequest("initial"), 3, "mo-Signalling")) },
      { f: "AMF", t: "AUSF", p: "SBI", m: "Nausf_UEAuthentication_Authenticate", i: "N12", d: "", enc: () => sbi("AMF", "AUSF", { service: "Nausf_UEAuthentication", method: "POST", path: "/nausf-auth/v1/ue-authentications", body: { supiOrSuci: "suci-0-001-01-0000-1-1-5a17c0de…", servingNetworkName: ID.snn } }) },
      { f: "AUSF", t: "UDM", p: "SBI", m: "Nudm_UEAuthentication_Get", i: "N13", d: "", enc: () => sbi("AUSF", "UDM", { service: "Nudm_UEAuthentication", method: "POST", path: "/nudm-ueau/v1/suci-0-001-01-0000-1-1-5a17c0de/security-information/generate-auth-data", body: { servingNetworkName: ID.snn, ausfInstanceId: "6f0e2a4c-0001-4b5a-9c3e-a0f1e2d3c4b5" } }) },
      { f: "UDM", t: "AUSF", p: "SBI", m: "200 OK (EAP_AKA_PRIME vector)", i: "N13", d: "Transformed vector: RAND, AUTN, XRES, CK', IK'.", enc: () => sbi("UDM", "AUSF", { service: "Nudm_UEAuthentication", status: 200, body: { authType: "EAP_AKA_PRIME", authenticationVector: { avType: "EAP_AKA_PRIME", rand: "4a9f…", xres: "e3b0…", autn: "91c2…", ckPrime: "…", ikPrime: "…" }, supi: SUPI } }) },
      { f: "AUSF", t: "AMF", p: "SBI", m: "201 Created (EAP-Request/AKA'-Challenge)", i: "N12", d: "", enc: () => sbi("AUSF", "AMF", { service: "Nausf_UEAuthentication", status: 201, loc: "/nausf-auth/v1/ue-authentications/ctx-2", body: { authType: "EAP_AKA_PRIME", "5gAuthData": "AQEAhDIBAAABBQAA…", _links: { "eap-session": { href: "/nausf-auth/v1/ue-authentications/ctx-2/eap-session" } } } }) },
      { f: "AMF", t: "gNB", p: "NGAP", m: "DownlinkNASTransport [Authentication request (EAP)]", i: "N2", d: "", enc: () => n2("AMF", "gNB", NG.dlNas(authReqEap())) },
      { f: "gNB", t: "UE", p: "RRC", m: "DLInformationTransfer [Authentication request]", i: "Uu", d: "", enc: () => rrc("DLInformationTransfer", [], authReqEap()) },
      { f: "UE", t: "UE", p: "NAS", m: "USIM checks AUTN, derives CK', IK'", i: "local", d: "", enc: () => act("UE", [["KDF input", ID.snn], ["Derives", "CK', IK' → MK → KAUSF"]]) },
      { f: "UE", t: "gNB", p: "RRC", m: "ULInformationTransfer [Authentication response (EAP)]", i: "Uu", d: "", enc: () => rrc("ULInformationTransfer", [], authRespEap()) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "UplinkNASTransport [Authentication response]", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.ulNas(authRespEap())) },
      { f: "AMF", t: "AUSF", p: "SBI", m: "POST eap-session (EAP-Response)", i: "N12", d: "", enc: () => sbi("AMF", "AUSF", { service: "Nausf_UEAuthentication", method: "POST", path: "/nausf-auth/v1/ue-authentications/ctx-2/eap-session", body: { eapPayload: "AgEAKDIBAAADAwBA…" } }) },
      { f: "AUSF", t: "AMF", p: "SBI", m: "200 OK (EAP-Success, KSEAF, SUPI)", i: "N12", d: "", enc: () => sbi("AUSF", "AMF", { service: "Nausf_UEAuthentication", status: 200, body: { authResult: "AUTHENTICATION_SUCCESS", eapPayload: "AwEABA==", kSeaf: "…", supi: SUPI } }) },
      { f: "AMF", t: "gNB", p: "NGAP", m: "DownlinkNASTransport [Security mode command + EAP-Success]", i: "N2", d: "EAP-Success travels in the SMC because NAS security is being set up at the same time.", enc: () => n2("AMF", "gNB", NG.dlNas(smcEap())) },
      { f: "gNB", t: "UE", p: "RRC", m: "DLInformationTransfer [Security mode command]", i: "Uu", d: "", enc: () => rrc("DLInformationTransfer", [], smcEap()) },
      { f: "UE", t: "gNB", p: "RRC", m: "ULInformationTransfer [Security mode complete]", i: "Uu", d: "", enc: () => rrc("ULInformationTransfer", [], NAS.smcComplete("initial")) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "UplinkNASTransport [Security mode complete]", i: "N2", d: "Registration then continues as in Initial registration.", enc: () => n2("gNB", "AMF", NG.ulNas(NAS.smcComplete("initial"))) },
    ] });
  // ---------- 5GS -> EPS handover ----------
  const leg = (proto, name, fields) => act(`${proto}: ${name}`, fields);
  NEW.push({ id: "ho-eps", title: "Handover 5GS to EPS (N26)", ref: "TS 23.502 §4.11.1.2.1", short: "NR to LTE with N26, SMF+PGW-C, UPF+PGW-U",
    summary: "The UE leaves NR coverage. The gNB starts an N2 handover towards an eNB; the AMF hands the UE context to the MME over N26, the MME prepares the SGW and eNB, and the SMF+PGW-C moves the PDN connection. Here the SMF is the combined SMF+PGW-C and the UPF the combined UPF+PGW-U.",
    guess: "S1AP, GTPv2-C (N26, S11, S5) and LTE RRC legs are shown decoded only and are not in the PCAP.",
    steps: () => [
      { f: "UE", t: "gNB", p: "RRC", m: "MeasurementReport (B1, E-UTRA neighbour)", i: "Uu", d: "", enc: () => rrc("MeasurementReport", [["event", "B1 inter-RAT"], ["E-UTRA PCI 301 RSRP", "-95 dBm"]]) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "HandoverRequired (fivegs-to-eps)", i: "N2", d: "Target is an eNB; the container is the E-UTRA source-eNB-to-target-eNB container.", enc: () => n2("gNB", "AMF", ngap(0, 12, 0, [amf(), ran(), ie(29, 0, "HandoverType", V.enumExt("HandoverType", 1, 2, "fivegs-to-eps")), ie(15, 1, "Cause", V.cause(0, 16, 6, "radioNetwork: handover-desirable-for-radio-reason")), ie(105, 0, "TargetID", CF.opaqueIe("TargetID (targeteNB-ID)", 12)), ie(101, 0, "SourceToTarget-TransparentContainer", CF.transparent("SourceToTarget-TransparentContainer", 40))], "HandoverRequired"), "best") },
      { f: "AMF", t: "SMF", p: "SBI", m: "Nsmf_PDUSession_RetrieveSMContext", i: "N11", d: "AMF gets the EPS bearer contexts mapped from the PDU session.", enc: () => sbi("AMF", "SMF", { service: "Nsmf_PDUSession", method: "POST", path: "/nsmf-pdusession/v1/sm-contexts/sm-1/retrieve", body: { targetMmeCap: { nonIpSupported: false }, smContextType: "EPS_PDN_CONNECTION" } }) },
      { f: "SMF", t: "AMF", p: "SBI", m: "200 OK (EPS PDN connection context)", i: "N11", d: "", enc: () => sbi("SMF", "AMF", { service: "Nsmf_PDUSession", status: 200, body: { smContextType: "EPS_PDN_CONNECTION", smContext: { pduSessionId: 1, dnn: "internet", epsBearerInfo: [{ ebi: 5, qos: "QCI 9" }] } } }) },
      { f: "AMF", t: "MME", p: "GTPv2", m: "Forward Relocation Request", i: "N26", d: "UE MM context mapped to EPS security context, PDN connections, target eNB ID.", ref: "TS 29.274 §7.3.1", enc: () => leg("GTPv2-C", "Forward Relocation Request", [["MM Context", "EPS security context (mapped from 5G)"], ["PDN Connection", "APN internet, EBI 5, PGW-C S5 F-TEID"], ["Target Identification", "eNB 301, TAI"], ["F-Container", "E-UTRAN transparent container"]]) },
      { f: "MME", t: "SGW", p: "GTPv2", m: "Create Session Request", i: "S11", d: "", enc: () => leg("GTPv2-C", "Create Session Request", [["PGW S5/S8 F-TEID", "SMF+PGW-C 10.20.0.2"], ["Bearer Context", "EBI 5"]]) },
      { f: "SGW", t: "MME", p: "GTPv2", m: "Create Session Response", i: "S11", d: "", enc: () => leg("GTPv2-C", "Create Session Response", [["S1-U SGW F-TEID", "for eNB uplink"]]) },
      { f: "MME", t: "eNB", p: "S1AP", m: "Handover Request", i: "S1-MME", d: "", ref: "TS 36.413", enc: () => leg("S1AP", "Handover Request", [["E-RABs To Be Setup", "E-RAB 5, QCI 9"], ["Security Context", "KeNB derived from mapped context"]]) },
      { f: "eNB", t: "MME", p: "S1AP", m: "Handover Request Acknowledge", i: "S1-MME", d: "", enc: () => leg("S1AP", "Handover Request Acknowledge", [["E-RABs Admitted", "E-RAB 5"], ["Target to Source Container", "RRCConnectionReconfiguration (mobilityControlInfo)"]]) },
      { f: "MME", t: "AMF", p: "GTPv2", m: "Forward Relocation Response", i: "N26", d: "", enc: () => leg("GTPv2-C", "Forward Relocation Response", [["Cause", "Request accepted"], ["F-Container", "target-to-source container"]]) },
      { f: "AMF", t: "gNB", p: "NGAP", m: "HandoverCommand", i: "N2", d: "", enc: () => n2("AMF", "gNB", ngap(1, 12, 0, [amf(1), ran(1), ie(29, 1, "HandoverType", V.enumExt("HandoverType", 1, 2, "fivegs-to-eps")), ie(106, 0, "TargetToSource-TransparentContainer", CF.transparent("TargetToSource-TransparentContainer", 32))], "HandoverCommand"), "best") },
      { f: "gNB", t: "UE", p: "RRC", m: "MobilityFromNRCommand (E-UTRA)", i: "Uu", d: "Carries the LTE RRCConnectionReconfiguration.", enc: () => rrc("MobilityFromNRCommand", [["targetRAT-Type", "eutra"], ["targetRAT-MessageContainer", "RRCConnectionReconfiguration"]]) },
      { f: "UE", t: "eNB", p: "RRC", m: "RRCConnectionReconfigurationComplete (LTE)", i: "LTE-Uu", d: "", enc: () => rrc("RRCConnectionReconfigurationComplete (E-UTRA)", [["rrc-TransactionIdentifier", 0]]) },
      { f: "eNB", t: "MME", p: "S1AP", m: "Handover Notify", i: "S1-MME", d: "", enc: () => leg("S1AP", "Handover Notify", [["E-UTRAN CGI", "001-01 cell 301"]]) },
      { f: "MME", t: "AMF", p: "GTPv2", m: "Forward Relocation Complete Notification", i: "N26", d: "", enc: () => leg("GTPv2-C", "Forward Relocation Complete Notification", []) },
      { f: "AMF", t: "MME", p: "GTPv2", m: "Forward Relocation Complete Acknowledge", i: "N26", d: "", enc: () => leg("GTPv2-C", "Forward Relocation Complete Acknowledge", [["Cause", "Request accepted"]]) },
      { f: "MME", t: "SGW", p: "GTPv2", m: "Modify Bearer Request", i: "S11", d: "", enc: () => leg("GTPv2-C", "Modify Bearer Request", [["eNB S1-U F-TEID", "downlink to eNB"]]) },
      { f: "SGW", t: "SMF", p: "GTPv2", m: "Modify Bearer Request", i: "S5-C", d: "SMF+PGW-C sees the UE now on E-UTRAN.", enc: () => leg("GTPv2-C", "Modify Bearer Request", [["RAT Type", "EUTRAN"], ["SGW S5-U F-TEID", "downlink to SGW"]]) },
      { f: "SMF", t: "UPF", p: "PFCP", m: "PFCP Session Modification Request (DL to SGW-U)", i: "N4", d: "", enc: () => pf("SMF", "UPF", CF.pfcp(52, 0x1001, 12, [CF.P.updateFar(2, [10, 50, 0, 2], 0x0000a001)])) },
      { f: "UPF", t: "SMF", p: "PFCP", m: "PFCP Session Modification Response", i: "N4", d: "", enc: () => pf("UPF", "SMF", CF.pfcp(53, 1, 12, [CF.P.cause()])) },
      { f: "SMF", t: "SGW", p: "GTPv2", m: "Modify Bearer Response", i: "S5-C", d: "", enc: () => leg("GTPv2-C", "Modify Bearer Response", [["Cause", "Request accepted"]]) },
      { f: "SGW", t: "MME", p: "GTPv2", m: "Modify Bearer Response", i: "S11", d: "", enc: () => leg("GTPv2-C", "Modify Bearer Response", [["Cause", "Request accepted"]]) },
      { f: "UE", t: "MME", p: "NAS", m: "Tracking Area Update (EPS)", i: "S1-MME", d: "UE performs a TAU in LTE right after the handover.", enc: () => leg("EPS NAS", "Tracking area update request", [["EPS update type", "TA updating"], ["Old GUTI", "mapped from 5G-GUTI"]]) },
      ...releaseToIdle(0, 2, 6, "radioNetwork: successful-handover").filter((s) => s.f !== "gNB" || s.t !== "UE"),
    ] });
  // ---------- IMS registration ----------
  NEW.push({ id: "ims-reg", title: "IMS registration", ref: "TS 24.229 §5.1.1, TS 33.203", short: "SIP REGISTER, IMS-AKA, P/I/S-CSCF, HSS",
    summary: "With an IMS PDU session up (DNN ims), the UE registers its public identity. The first REGISTER is challenged with IMS-AKA (401), the UE answers over the new IPsec SAs and the S-CSCF accepts with 200 OK. SIP rides the user plane: UE → gNB → UPF → P-CSCF.",
    steps: () => [
      { f: "UE", t: "UE", p: "NAS", m: "Precondition: IMS PDU session (DNN ims), P-CSCF address", i: "local", d: "P-CSCF IPv4 address came in the PCO of the PDU Session Establishment Accept.", enc: () => act("Precondition", [["DNN", "ims"], ["5QI", "5 (IMS signalling)"], ["P-CSCF", IP.P]]) },
      { f: "UE", t: "PCSCF", p: "SIP", m: "REGISTER (no credentials)", i: "Gm", d: "Security-Client offers IPsec parameters.", enc: () => sipw("UE", "PCSCF", register(["UE"], 1, false)) },
      { f: "PCSCF", t: "ICSCF", p: "SIP", m: "REGISTER", i: "Mw", d: "", enc: () => sipw("PCSCF", "ICSCF", register(["P", "UE"], 1, false)) },
      { f: "ICSCF", t: "HSS", p: "Diameter", m: "UAR / UAA (find S-CSCF)", i: "Cx", d: "", enc: () => dia("User-Authorization-Request / Answer", [["Public-Identity", IMPU], ["Server-Name (answer)", `sip:${IP.S}:5060`]]) },
      { f: "ICSCF", t: "SCSCF", p: "SIP", m: "REGISTER", i: "Mw", d: "", enc: () => sipw("ICSCF", "SCSCF", register(["I", "P", "UE"], 1, false)) },
      { f: "SCSCF", t: "HSS", p: "Diameter", m: "MAR / MAA (IMS-AKA vector)", i: "Cx", d: "", enc: () => dia("Multimedia-Auth-Request / Answer", [["SIP-Auth-Scheme", "Digest-AKAv1-MD5"], ["SIP-Authenticate", "RAND || AUTN"], ["Confidentiality / Integrity-Key", "CK, IK"]]) },
      { f: "SCSCF", t: "ICSCF", p: "SIP", m: "401 Unauthorized", i: "Mw", d: "", enc: () => sipw("SCSCF", "ICSCF", resp(401, "Unauthorized", ["I", "P", "UE"], "1 REGISTER", [["WWW-Authenticate", `Digest realm="${DOM}",nonce="Q2hhbGxlbmdlUkFORHxBVVRO",algorithm=AKAv1-MD5,qop="auth",ik="…",ck="…"`]])) },
      { f: "ICSCF", t: "PCSCF", p: "SIP", m: "401 Unauthorized", i: "Mw", d: "", enc: () => sipw("ICSCF", "PCSCF", resp(401, "Unauthorized", ["P", "UE"], "1 REGISTER", [["WWW-Authenticate", `Digest realm="${DOM}",nonce="Q2hhbGxlbmdlUkFORHxBVVRO",algorithm=AKAv1-MD5,qop="auth",ik="…",ck="…"`]])) },
      { f: "PCSCF", t: "UE", p: "SIP", m: "401 Unauthorized (Security-Server)", i: "Gm", d: "P-CSCF keeps CK/IK to set up IPsec SAs and strips them before forwarding.", enc: () => sipw("PCSCF", "UE", resp(401, "Unauthorized", ["UE"], "1 REGISTER", [["WWW-Authenticate", `Digest realm="${DOM}",nonce="Q2hhbGxlbmdlUkFORHxBVVRO",algorithm=AKAv1-MD5,qop="auth"`], ["Security-Server", "ipsec-3gpp;q=0.1;alg=hmac-sha-1-96;spi-c=3333;spi-s=4444;port-c=5066;port-s=5068"]])) },
      { f: "UE", t: "UE", p: "NAS", m: "ISIM runs AKA, IPsec SAs up", i: "local", d: "", enc: () => act("UE", [["Checks", "AUTN"], ["Computes", "RES, CK, IK"], ["IPsec", "two SA pairs with the P-CSCF"]]) },
      { f: "UE", t: "PCSCF", p: "SIP", m: "REGISTER (Authorization: RES)", i: "Gm", d: "Sent over IPsec in reality; cleartext here so Wireshark can show it.", enc: () => sipw("UE", "PCSCF", register(["UE"], 2, true)) },
      { f: "PCSCF", t: "ICSCF", p: "SIP", m: "REGISTER", i: "Mw", d: "", enc: () => sipw("PCSCF", "ICSCF", register(["P", "UE"], 2, true)) },
      { f: "ICSCF", t: "SCSCF", p: "SIP", m: "REGISTER", i: "Mw", d: "(UAR/UAA repeated, omitted.)", enc: () => sipw("ICSCF", "SCSCF", register(["I", "P", "UE"], 2, true)) },
      { f: "SCSCF", t: "HSS", p: "Diameter", m: "SAR / SAA (store S-CSCF, get profile)", i: "Cx", d: "", enc: () => dia("Server-Assignment-Request / Answer", [["Server-Assignment-Type", "REGISTRATION"], ["User-Data", "IMS subscription with iFCs"]]) },
      { f: "SCSCF", t: "ICSCF", p: "SIP", m: "200 OK", i: "Mw", d: "", enc: () => sipw("SCSCF", "ICSCF", resp(200, "OK", ["I", "P", "UE"], "2 REGISTER", [["Contact", `<sip:${IP.UE}:5060>;expires=600000`], ["P-Associated-URI", `<sip:+33612345678@${DOM}>, <tel:+33612345678>`], ["Service-Route", `<sip:orig@${IP.S};lr>`]])) },
      { f: "ICSCF", t: "PCSCF", p: "SIP", m: "200 OK", i: "Mw", d: "", enc: () => sipw("ICSCF", "PCSCF", resp(200, "OK", ["P", "UE"], "2 REGISTER", [["Contact", `<sip:${IP.UE}:5060>;expires=600000`], ["P-Associated-URI", `<sip:+33612345678@${DOM}>, <tel:+33612345678>`]])) },
      { f: "PCSCF", t: "UE", p: "SIP", m: "200 OK", i: "Gm", d: "UE is registered for MMTel voice.", enc: () => sipw("PCSCF", "UE", resp(200, "OK", ["UE"], "2 REGISTER", [["Contact", `<sip:${IP.UE}:5060>;expires=600000`], ["P-Associated-URI", `<sip:+33612345678@${DOM}>, <tel:+33612345678>`]])) },
    ] });
  // ---------- VoNR call ----------
  NEW.push({ id: "vonr", title: "VoNR call setup (MO)", ref: "TS 24.229, TS 23.228 §5.6, TS 23.503", short: "INVITE, preconditions, 5QI 1 flow via PCF",
    summary: "A registered UE calls +33698765432. The INVITE carries an EVS/AMR-WB offer with QoS preconditions. When the SDP answer arrives, the P-CSCF asks the PCF for media resources, which triggers a PDU session modification that adds a 5QI 1 voice flow; then the call rings, is answered and acknowledged.",
    steps: () => [
      { f: "UE", t: "PCSCF", p: "SIP", m: "INVITE (SDP offer)", i: "Gm", d: "", enc: () => sipw("UE", "PCSCF", invite(["UE"])) },
      { f: "PCSCF", t: "UE", p: "SIP", m: "100 Trying", i: "Gm", d: "", enc: () => sipw("PCSCF", "UE", resp(100, "Trying", ["UE"], "1 INVITE")) },
      { f: "PCSCF", t: "SCSCF", p: "SIP", m: "INVITE", i: "Mw", d: "", enc: () => sipw("PCSCF", "SCSCF", invite(["P", "UE"])) },
      { f: "SCSCF", t: "REMOTE", p: "SIP", m: "INVITE (to terminating network)", i: "Mm / Ici", d: "Via MMTel AS and the terminating network, collapsed here.", enc: () => sipw("SCSCF", "REMOTE", invite(["S", "P", "UE"])) },
      { f: "REMOTE", t: "SCSCF", p: "SIP", m: "183 Session Progress (SDP answer)", i: "Mm / Ici", d: "", enc: () => sipw("REMOTE", "SCSCF", resp(183, "Session Progress", ["S", "P", "UE"], "1 INVITE", [["Require", "100rel,precondition"], ["RSeq", "1"]], SDP_ANSWER)) },
      { f: "SCSCF", t: "PCSCF", p: "SIP", m: "183 Session Progress", i: "Mw", d: "", enc: () => sipw("SCSCF", "PCSCF", resp(183, "Session Progress", ["P", "UE"], "1 INVITE", [["Require", "100rel,precondition"], ["RSeq", "1"]], SDP_ANSWER)) },
      { f: "PCSCF", t: "PCF", p: "SBI", m: "Npcf_PolicyAuthorization_Create (media components)", i: "N5", d: "P-CSCF (as AF) describes the audio stream from the SDP offer/answer.", ref: "TS 29.514 §5.2.2.2", enc: () => sbi("PCSCF", "PCF", { service: "Npcf_PolicyAuthorization", method: "POST", path: "/npcf-policyauthorization/v1/app-sessions", body: { ascReqData: { afAppId: "urn:urn-7:3gpp-service.ims.icsi.mmtel", ueIpv4: IP.UE, dnn: "ims", medComponents: { "1": { medCompN: 1, medType: "AUDIO", marBwUl: "41 Kbps", marBwDl: "41 Kbps", codecs: ["downlink\noffer\nm=audio 49152 RTP/AVP 96 97"], medSubComps: { "1": { fNum: 1, fDescs: ["permit out 17 from 10.99.0.50 50000 to 10.45.0.2 49152"] } } } }, notifUri: "http://pcscf.ims/npcf-cb" } } }) },
      { f: "PCF", t: "PCSCF", p: "SBI", m: "201 Created", i: "N5", d: "", enc: () => sbi("PCF", "PCSCF", { service: "Npcf_PolicyAuthorization", status: 201, loc: "/npcf-policyauthorization/v1/app-sessions/as-1", body: { ascRespData: { servAuthInfo: "TP_NOT_KNOWN" } } }) },
      ...qosMod("vonr"),
      { f: "PCSCF", t: "UE", p: "SIP", m: "183 Session Progress (SDP answer)", i: "Gm", d: "", enc: () => sipw("PCSCF", "UE", resp(183, "Session Progress", ["UE"], "1 INVITE", [["Require", "100rel,precondition"], ["RSeq", "1"]], SDP_ANSWER)) },
      { f: "UE", t: "UE", p: "NAS", m: "PRACK / UPDATE: local QoS precondition met", i: "local", d: "UE confirms the 5QI 1 flow is in place (PRACK, UPDATE and their 200 OKs collapsed).", enc: () => act("Preconditions", [["a=curr:qos local", "sendrecv"], ["a=curr:qos remote", "sendrecv"]]) },
      { f: "REMOTE", t: "SCSCF", p: "SIP", m: "180 Ringing", i: "Mm / Ici", d: "", enc: () => sipw("REMOTE", "SCSCF", resp(180, "Ringing", ["S", "P", "UE"], "1 INVITE")) },
      { f: "SCSCF", t: "PCSCF", p: "SIP", m: "180 Ringing", i: "Mw", d: "", enc: () => sipw("SCSCF", "PCSCF", resp(180, "Ringing", ["P", "UE"], "1 INVITE")) },
      { f: "PCSCF", t: "UE", p: "SIP", m: "180 Ringing", i: "Gm", d: "", enc: () => sipw("PCSCF", "UE", resp(180, "Ringing", ["UE"], "1 INVITE")) },
      { f: "REMOTE", t: "SCSCF", p: "SIP", m: "200 OK (answered)", i: "Mm / Ici", d: "", enc: () => sipw("REMOTE", "SCSCF", resp(200, "OK", ["S", "P", "UE"], "1 INVITE", [["Contact", "<sip:+33698765432@10.99.0.50:5060>"]])) },
      { f: "SCSCF", t: "PCSCF", p: "SIP", m: "200 OK", i: "Mw", d: "", enc: () => sipw("SCSCF", "PCSCF", resp(200, "OK", ["P", "UE"], "1 INVITE", [["Contact", "<sip:+33698765432@10.99.0.50:5060>"]])) },
      { f: "PCSCF", t: "UE", p: "SIP", m: "200 OK", i: "Gm", d: "", enc: () => sipw("PCSCF", "UE", resp(200, "OK", ["UE"], "1 INVITE", [["Contact", "<sip:+33698765432@10.99.0.50:5060>"]])) },
      { f: "UE", t: "PCSCF", p: "SIP", m: "ACK", i: "Gm", d: "", enc: () => sipw("UE", "PCSCF", ack(["UE"])) },
      { f: "PCSCF", t: "SCSCF", p: "SIP", m: "ACK", i: "Mw", d: "", enc: () => sipw("PCSCF", "SCSCF", ack(["P", "UE"])) },
      { f: "SCSCF", t: "REMOTE", p: "SIP", m: "ACK", i: "Mm / Ici", d: "", enc: () => sipw("SCSCF", "REMOTE", ack(["S", "P", "UE"])) },
      { f: "UE", t: "REMOTE", p: "GTP-U", m: "RTP voice on QFI 2 (5QI 1)", i: "media", d: "EVS frames every 20 ms on DRB2 / QFI 2.", enc: () => act("RTP", [["Payload type", "96 (EVS)"], ["Packetisation", "20 ms"], ["QoS", "5QI 1, GBR 41 kbit/s"]]) },
    ] });
  // ---------- Location services (MT-LR) ----------
  NEW.push({ id: "lcs", title: "Location services (5GC-MT-LR)", ref: "TS 23.273 §6.1.2", short: "GMLC, LMF, LPP to UE, NRPPa to gNB",
    summary: "An LCS client asks the GMLC for a UE's position. The GMLC finds the serving AMF via the UDM, the AMF picks an LMF, and the LMF runs LPP with the UE (through NAS) and NRPPa with the gNB (through NGAP) before returning a location estimate.",
    guess: "LPP and NRPPa payloads are placeholder bytes, so those messages are marked partial in the PCAP.",
    steps: () => [
      { f: "GMLC", t: "GMLC", p: "SBI", m: "LCS client request (MT-LR)", i: "local", d: "", enc: () => act("Ngmlc_Location_ProvideLocation", [["target", "msisdn-33612345678"], ["QoS", "horizontal accuracy 50 m"]]) },
      { f: "GMLC", t: "UDM", p: "SBI", m: "Nudm_UECM_Get (serving AMF)", i: "NL6", d: "", enc: () => sbi("GMLC", "UDM", { service: "Nudm_UECM", method: "GET", path: `/nudm-uecm/v1/msisdn-33612345678/registrations/amf-3gpp-access` }) },
      { f: "UDM", t: "GMLC", p: "SBI", m: "200 OK", i: "NL6", d: "", enc: () => sbi("UDM", "GMLC", { service: "Nudm_UECM", status: 200, body: { amfInstanceId: "a1f00001-0000-4000-8000-000000000001", guami: { plmnId: { mcc: "001", mnc: "01" }, amfId: "010041" } } }) },
      { f: "GMLC", t: "AMF", p: "SBI", m: "Namf_Location_ProvidePositioningInfo", i: "NL2", d: "", ref: "TS 29.518 §5.5.2.2", enc: () => sbi("GMLC", "AMF", { service: "Namf_Location", method: "POST", path: `/namf-loc/v1/${SUPI}/provide-pos-info`, body: { lcsClientType: "VALUE_ADDED_SERVICES", lcsLocation: "CURRENT_LOCATION", locationQoS: { hAccuracy: 50 } } }) },
      { f: "AMF", t: "LMF", p: "SBI", m: "Nlmf_Location_DetermineLocation", i: "NL1", d: "", enc: () => sbi("AMF", "LMF", { service: "Nlmf_Location", method: "POST", path: "/nlmf-loc/v1/determine-location", body: { supi: SUPI, ecgi: null, ncgi: { plmnId: { mcc: "001", mnc: "01" }, nrCellId: "000000101" }, locationQoS: { hAccuracy: 50 } } }) },
      { f: "LMF", t: "AMF", p: "SBI", m: "Namf_Communication_N1N2MessageTransfer (LPP Request Capabilities)", i: "NL1", d: "", enc: () => sbi("LMF", "AMF", { service: "Namf_Communication", method: "POST", path: `/namf-comm/v1/ue-contexts/${SUPI}/n1-n2-messages`, body: { n1MessageContainer: { n1MessageClass: "LPP", n1MessageContent: { contentId: "lpp" } }, lcsCorrelationId: "lcs-1" } }) },
      { f: "AMF", t: "LMF", p: "SBI", m: "200 OK", i: "NL1", d: "", enc: () => sbi("AMF", "LMF", { service: "Namf_Communication", status: 200, body: { cause: "N1_MSG_TRANSFER_INITIATED" } }) },
      { f: "AMF", t: "gNB", p: "NGAP", m: "DownlinkNASTransport [DL NAS transport: LPP]", i: "N2", d: "Payload container type LPP.", enc: () => n2("AMF", "gNB", NG.dlNas(dlNas(3, lpp("RequestCapabilities"))), "best") },
      { f: "gNB", t: "UE", p: "RRC", m: "DLInformationTransfer [LPP Request Capabilities]", i: "Uu", d: "", enc: () => rrc("DLInformationTransfer", [], dlNas(3, lpp("RequestCapabilities"))) },
      { f: "UE", t: "gNB", p: "RRC", m: "ULInformationTransfer [LPP Provide Capabilities]", i: "Uu", d: "UE supports DL-TDOA, multi-RTT, A-GNSS.", enc: () => rrc("ULInformationTransfer", [], ulNas(3, lpp("ProvideCapabilities"))) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "UplinkNASTransport [LPP Provide Capabilities]", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.ulNas(ulNas(3, lpp("ProvideCapabilities"))), "best") },
      { f: "AMF", t: "LMF", p: "SBI", m: "Namf_Communication_N1MessageNotify (LPP)", i: "NL1", d: "", enc: () => sbi("AMF", "LMF", { service: "Namf_Communication", method: "POST", path: "/nlmf-cb/v1/n1-message-notify", body: { n1MessageContainer: { n1MessageClass: "LPP", n1MessageContent: { contentId: "lpp" } }, lcsCorrelationId: "lcs-1" } }) },
      { f: "LMF", t: "AMF", p: "SBI", m: "N1N2MessageTransfer (NRPPa measurement request)", i: "NL1", d: "LMF also asks the gNB for measurements (for example UL-RTOA / gNB Rx-Tx) over NRPPa.", enc: () => sbi("LMF", "AMF", { service: "Namf_Communication", method: "POST", path: `/namf-comm/v1/ue-contexts/${SUPI}/n1-n2-messages`, body: { n2InfoContainer: { n2InformationClass: "NRPPa", nrppaInfo: { nfId: "1b000001-0000-4000-8000-000000000001", nrppaPdu: { ngapIeType: "NRPPA_PDU", ngapData: { contentId: "nrppa" } } } }, lcsCorrelationId: "lcs-1" } }) },
      { f: "AMF", t: "gNB", p: "NGAP", m: "DownlinkUEAssociatedNRPPaTransport", i: "N2", d: "", ref: "TS 38.413 §8.10", enc: () => n2("AMF", "gNB", NG.nrppa(true, "NRPPa measurement request"), "best") },
      { f: "gNB", t: "AMF", p: "NGAP", m: "UplinkUEAssociatedNRPPaTransport", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.nrppa(false, "NRPPa measurement response"), "best") },
      { f: "AMF", t: "LMF", p: "SBI", m: "Namf_Communication_N2InfoNotify (NRPPa)", i: "NL1", d: "", enc: () => sbi("AMF", "LMF", { service: "Namf_Communication", method: "POST", path: "/nlmf-cb/v1/n2-info-notify", body: { n2InfoContainer: { n2InformationClass: "NRPPa" }, lcsCorrelationId: "lcs-1" } }) },
      { f: "LMF", t: "LMF", p: "SBI", m: "Compute position", i: "local", d: "", enc: () => act("LMF", [["Method", "multi-RTT + A-GNSS hybrid"], ["Estimate", "48.8566 N, 2.3522 E ± 20 m"]]) },
      { f: "LMF", t: "AMF", p: "SBI", m: "200 OK (location estimate)", i: "NL1", d: "", enc: () => sbi("LMF", "AMF", { service: "Nlmf_Location", status: 200, body: { locationEstimate: { shape: "POINT_UNCERTAINTY_CIRCLE", point: { lat: 48.8566, lon: 2.3522 }, uncertainty: 20 }, positioningDataList: ["MULTI_RTT", "A_GNSS"] } }) },
      { f: "AMF", t: "GMLC", p: "SBI", m: "200 OK (location estimate)", i: "NL2", d: "GMLC returns the position to the LCS client.", enc: () => sbi("AMF", "GMLC", { service: "Namf_Location", status: 200, body: { locationEstimate: { shape: "POINT_UNCERTAINTY_CIRCLE", point: { lat: 48.8566, lon: 2.3522 }, uncertainty: 20 } } }) },
    ] });
  // ---------- NTN: satellite switch ----------
  NEW.push({ id: "ntn-switch", ntnFlow: true, title: "Satellite switch with resync (Rel-18)", ref: "TS 38.300 §16.14.3 (Rel-18), TS 38.331 SIB19", short: "Same PCI, new satellite, no handover",
    summary: "With quasi-earth-fixed cells, the feeder or serving satellite changes while the cell (PCI, NCGI) stays the same. Rel-18 lets the UE switch satellites without a handover: SIB19 announces the next satellite's ephemeris and the switch time, and the UE re-synchronises DL timing and recomputes TA and Doppler.",
    guess: "Field names for the Rel-18 satellite-switch parameters (t-ServiceStart, satSwitchWithReSync) may differ from the final ASN.1 and should be verified.",
    steps: () => [
      { f: "SAT", t: "UE", p: "NTN", m: "SIB19: current + next satellite, switch time", i: "Uu via satellite", d: "", enc: () => act("SIB19-r18", [["ntn-Config", "current satellite ephemeris, epoch"], ["satSwitchWithReSync-r18", "next satellite ntn-Config + t-ServiceStart"], ["t-Service", "T0 + 60 s (current satellite stops)"]]) },
      { f: "gNB", t: "UE", p: "RRC", m: "RRCReconfiguration (satellite switch config, connected UE)", i: "Uu", d: "Connected UEs can get the same info dedicated, optionally with a RACH-less configuration.", enc: () => rrc("RRCReconfiguration", [["satSwitchWithReSync", "next ntn-Config, switch time"], ["rach-Less", "target TA + UL grant (optional)"]]) },
      { f: "UE", t: "UE", p: "NTN", m: "At t-ServiceStart: resync DL, recompute TA", i: "local", d: "Hard switch: one satellite at a time. Soft switch: both visible briefly, UE moves at the configured time.", enc: () => act("UE", [["DL sync", "re-acquire SSB through the new satellite"], ["TA", "new UE-specific TA from next ephemeris"], ["Doppler", "re-compensate"], ["PCI / NCGI", "unchanged"]]) },
      { f: "SAT2", t: "UE", p: "NTN", m: "Service through next satellite", i: "Uu via satellite", d: "", enc: () => act("Next satellite", [["Cell", "same PCI, same NCGI"], ["Signalling to core", "none (no path switch)"]]) },
      { f: "UE", t: "gNB", p: "RRC", m: "UL transmission (RACH-less or RACH)", i: "Uu", d: "If no RACH-less grant was configured, the UE does a RACH to correct timing.", enc: () => rrc("PUSCH / PRACH", [["mode", "RACH-less with pre-configured grant"]]) },
    ] });
  // ---------- NTN: discontinuous coverage ----------
  NEW.push({ id: "ntn-dc", ntnFlow: true, title: "Discontinuous coverage (Rel-18)", ref: "TS 23.501 §5.4.13 (5GSAT_Ph2), TS 24.501 Rel-18", short: "Unavailability period, MT data held back",
    summary: "With a sparse constellation the UE knows from ephemeris when it will lose coverage. It tells the AMF the start and length of the unavailability period, and the AMF adapts timers and treats the UE as unreachable instead of paging into a gap.",
    guess: "IE names and the HTTP status the AMF uses for an unreachable UE are an interpretation of Rel-18 and should be checked against TS 24.501 / TS 29.518.",
    steps: () => [
      { f: "UE", t: "UE", p: "NTN", m: "Predict coverage gap from ephemeris", i: "local", d: "", enc: () => act("UE", [["Gap start", "T0 + 120 s"], ["Gap length", "15 min"]]) },
      { f: "UE", t: "gNB", p: "RRC", m: "ULInformationTransfer [Registration request (mobility) + unavailability info]", i: "Uu", d: "", enc: () => rrc("ULInformationTransfer", [], (() => { const t = NAS.regRequest("mobility", { identity: "guti", ngksi: 0 }); t.c.push(I("Unavailability information (Rel-18)", "start in 120 s, duration 900 s. Shown, not encoded")); return t; })()) },
      { f: "gNB", t: "AMF", p: "NGAP", m: "UplinkNASTransport [Registration request]", i: "N2", d: "", enc: () => n2("gNB", "AMF", NG.ulNas(NAS.regRequest("mobility", { identity: "guti", ngksi: 0 }))) },
      { f: "AMF", t: "AMF", p: "NAS", m: "Store unavailability period, adapt timers", i: "local", d: "Mobile reachable timer and periodic registration timer are set past the gap; paging is suppressed during it.", enc: () => act("AMF", [["UE state", "unreachable from T0+120 s to T0+1020 s"], ["T3512", "extended past the gap"]]) },
      { f: "AMF", t: "gNB", p: "NGAP", m: "DownlinkNASTransport [Registration accept]", i: "N2", d: "", enc: () => n2("AMF", "gNB", NG.dlNas(prot(NAS.regAccept({})))) },
      { f: "gNB", t: "UE", p: "RRC", m: "DLInformationTransfer [Registration accept]", i: "Uu", d: "", enc: () => rrc("DLInformationTransfer", [], prot(NAS.regAccept({}))) },
      { f: "SMF", t: "AMF", p: "SBI", m: "N1N2MessageTransfer during the gap", i: "N11", d: "Downlink data arrives while the UE is out of coverage.", enc: () => sbi("SMF", "AMF", { service: "Namf_Communication", method: "POST", path: `/namf-comm/v1/ue-contexts/${SUPI}/n1-n2-messages`, body: { n2InfoContainer: { n2InformationClass: "SM" }, pduSessionId: 1 } }) },
      { f: "AMF", t: "SMF", p: "SBI", m: "504 UE_NOT_REACHABLE (with estimated wait time)", i: "N11", d: "SMF keeps the data buffered (or drops it per policy) and retries after the gap.", enc: () => sbi("AMF", "SMF", { service: "Namf_Communication", status: 504, body: { status: 504, cause: "UE_NOT_REACHABLE", title: "UE in discontinuous coverage gap" } }) },
      { f: "UE", t: "UE", p: "NTN", m: "Coverage returns, UE resumes", i: "local", d: "UE is reachable again; the next service request or paging delivers the held data.", enc: () => act("UE", [["Back in coverage", "T0 + 1020 s"]]) },
    ] });

  // ---------- group + order ----------
  const add = (g, p) => { p.group = g; p.extra = p.extra || []; P.push(p); };
  const G_ = { reg: "Registration & security", sess: "Connections & sessions", mob: "Mobility", voice: "Voice & messaging", bc: "Broadcast & location", ntn: "NTN (satellite)" };
  const groupOf = { registration: "reg", emergency: "reg", "eap-aka": "reg", slice: "reg", "cfg-update": "reg", "dereg-ue": "reg", "dereg-nw": "reg", pdu: "sess", "pdu-mod": "sess", "pdu-rel": "sess", "an-release": "sess", "sr-ue": "sess", "sr-nw": "sess", xnho: "mob", n2ho: "mob", "ho-eps": "mob", "ims-reg": "voice", vonr: "voice", "sms-mo": "voice", "sms-mt": "voice", cbs: "bc", lcs: "bc", "ntn-reg": "ntn", "ntn-cho": "ntn", "ntn-ta": "ntn", "ntn-switch": "ntn", "ntn-dc": "ntn" };
  NEW.forEach((p) => add("", p));
  const order = Object.keys(groupOf);
  P.forEach((p) => { p.group = G_[groupOf[p.id]] || p.group; });
  P.sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));
})(typeof CF !== "undefined" ? CF : require("./core.js"), typeof FLOWS !== "undefined" ? FLOWS : require("./flows.js"));
