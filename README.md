# FlowTrace

FlowTrace is a step-through reference for 5G standalone signalling procedures. Each procedure can be
viewed three ways:

- **Components**: the network functions involved, with each message animated over its interface (Uu, N1, N2, N4, Xn, SBI…).
- **Sequence**: a conventional ladder diagram, exportable as a 2x PNG.
- **Packets**: a Wireshark-style list with a decoded field tree and hex view, and a `.pcap` download.

An **NTN overlay** shows what changes when the RAN is a satellite (Rel-17 NR-NTN and
Rel-18 enhancements), and a separate page has a delay / Doppler calculator.

**Live site:** https://kbaccar.github.io/5g-callflow/

## Procedures

| Area | Procedures |
|---|---|
| Registration & security | Initial registration, emergency (unauthenticated) registration, EAP-AKA', network slice selection, UE configuration update, UE- and network-initiated deregistration |
| Connections & sessions | PDU session establishment / modification / release, AN release, UE- and network-triggered service request |
| Mobility | Xn handover, N2 handover, 5GS → EPS handover over N26 |
| Messaging & services | SMS over NAS (MO, MT), cell broadcast (PWS), IMS registration, VoNR call setup, location services (5GC-MT-LR) |
| NTN | Registration over satellite, conditional handover, moving-cell tracking areas, satellite switch with resync, discontinuous coverage |

References are given per procedure and per message (TS 23.501, 23.502, 24.501, 38.300,
38.331, 38.413, 29.5xx).

## Captures

The page builds captures in the browser. Prebuilt ones are in [`captures/`](captures/).

- Ethernet / IPv4. NGAP on SCTP 38412, XnAP on SCTP 38422, PFCP on UDP 8805, SBI as
  cleartext HTTP/2 on TCP 80, SIP on UDP 5060.
- NAS after security activation uses 5G-EA0. In Wireshark enable
  *Preferences › Protocols › NAS-5GS › Try to detect and decode 5G-EA0 ciphered messages*.
- Keys, MACs, RAND/AUTN and SUCI output are random. Handover containers, LPP and NRPPa
  payloads are placeholders and are marked *partial*; Wireshark flags them as malformed.
- Air-interface RRC, S1AP, GTPv2-C, Diameter and MAP legs are shown decoded on the page
  but are not in the captures.

Checked with Wireshark 4.2.

## Building

No dependencies beyond Node 18+.

```sh
npm run build        # writes dist/index.html (single self-contained file) and dist/captures/
npm run serve        # build, then serve dist/ on http://localhost:8000
```

Source layout:

```
src/
  page.html   markup; the build inlines the files below into it
  style.css
  core.js     byte encoders (NAS-5GS, NGAP/XnAP APER, PFCP, HTTP/2, SIP) and the pcap/zip writer
  flows.js    procedure definitions, part 1
  ext.js      procedure definitions, part 2; procedure groups and order
  app.js      UI: diagrams, sequence chart, packet list, inspector, NTN page
scripts/build.js
captures/     sample .pcap files
```

Pushing to `main` deploys to GitHub Pages through `.github/workflows/pages.yml`.

## Accuracy

This is a learning aid, not a conformance reference. Flows follow the specifications
but simplify optional branches, and items marked FFS still need a clause check.
Corrections are welcome as issues or pull requests.
