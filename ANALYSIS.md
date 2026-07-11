# ADWS-BOF: Repository Analysis Report

## Executive Summary

ADWS-BOF is a Cobalt Strike Beacon Object File that performs LDAP-style Active Directory enumeration over the Active Directory Web Services protocol (TCP/9389) instead of classic LDAP (389/636), giving red teams a quieter query surface against defenders that instrument only the traditional LDAP client stack. The tool is a C/C++ port of the ZakiPedio `BridgeHead` library, implementing the full ADWS stack — MC-NMF framing, MS-NNS session encryption, SSPI NTLM sign-and-seal, and MC-NBFSE .NET binary XML encoding — inside a single 3271-line translation unit that respects BOF constraints (no CRT, dynapi-resolved imports, `BeaconVirtualAlloc`-backed heap). It supports both current-token and explicit-credential authentication, auto-resolves the DC via `DsGetDcNameA` when no IP is supplied, and pretty-prints returned objects with decoded SID/GUID values. The technique is real and effective, but the implementation carries substantial static IOCs (unobfuscated SOAP namespaces, verbose SOAPHound-shaped state machine, NTLM-only auth on port 9389), several memory-safety bugs (heap leaks in `ntlm_get_token` and `nmf_read_byte`, off-by-one in the NBFSE decoder), and dead debug scaffolding. For defenders, the combination of TCP/9389 from a non-standard client, an NMF preamble containing `application/negotiate`, and DC-side ADWS logging provides a reliable detection lattice.

## 1. Project Overview

### 1.1 Purpose

ADWS-BOF replaces the typical `ldapsearch`-style BOF's transport (LDAP over 389/636 via `Wldap32!ldap_*`) with the ADWS SOAP endpoint at `net.tcp://<dc>:9389/ActiveDirectoryWebServices/Windows/Enumeration`. From an operator's perspective the interface is the same — supply an LDAP filter, a base DN, and an attribute list — but the wire protocol is Microsoft's WS-Enumeration/WS-Transfer dialect over a .NET binary XML encoding (MC-NBFSE) wrapped in NTLM-signed MS-NNS records, framed by MC-NMF. Motivations:

- LDAP 389/636 is heavily instrumented (Sysmon 22, ETW `Microsoft-Windows-LDAP-Client`, DC event 1644, Defender for Identity).
- Port 9389 has historically had thinner client-side telemetry and less mature signature coverage; Defender for Identity only added ADWS-specific analytics from ~2023.
- Same LDAP filter language and result set as regular directory queries — no reduction in expressiveness.

The BOF accepts either the beacon's current access token (username `NULL` sentinel) or explicit `--username`/`--password`, and prints each returned object with attributes, decoding `objectSid` and `objectGUID` to canonical string form.

### 1.2 Repository Layout

```
ADWS-BOF/
|-- README.md                  Usage, examples (creds/token/DC autoresolve), TODO list
|-- adws.cna                   Aggressor script: registers 'adwsldapsearch',
|                              parses --flags, bof_pack "zzzzzzz", inline-executes 'go'
|-- ADWS-BOF/
|   |-- adwsldap.cpp           Full BOF (3271 lines): NMF/NNS/NTLM/NBFSE stack + ADWS client
|   |-- ADWS-BOF.vcxproj       MSBuild project (v145, C++20, Debug/Release/UnitTest)
|   |-- Makefile               nmake target invoked by vcxproj
|   |-- beacon.h, beacon_gate.h, sleepmask.h    Beacon SDK headers
|   `-- base/
|       |-- helpers.h          BOF helpers (DFR macros, bof:: mocking)
|       |-- mock.h/mock.cpp    Debug-only mock runtime so 'go' can be driven from main()
|       `-- mock_syscalls.cpp  Syscall mocks for non-UnitTest debug builds
`-- utils/boflint.py           COFF lint helper (unresolved externs, TLS, bad relocs)
```

### 1.3 Build & Debug Model

A BOF is a relocatable COFF object file — the raw output of `cl.exe /c` before linking. Beacon acts as a mini-linker: it downloads the COFF, allocates memory, copies each section, applies base relocations, and resolves external symbols against either its own exported `Beacon*` API or dynamically resolved Win32 imports via the `LIBRARY$Function` naming convention. It then calls the `go` symbol.

The Makefile has two profiles:

- **Release `all`** — compiles each `.cpp` to `.obj`, renames to `*.x64.o` under `x64\Release\`. This is the file the CNA loads. After each `.obj` build, `utils/boflint.py --loader cs` inspects the COFF for BOF-unfriendly patterns.
- **Debug `all-debug`** — compiles the same sources plus `base/mock.cpp` and links to a standalone `.exe` for direct debugger runs.

Key `CFLAGS`:

| Flag | Purpose |
|---|---|
| `/c` | Compile only, produce `.obj` (BOFs are never linked) |
| `/GS-` | Disable stack cookies (reference the missing CRT `__security_cookie`) |
| `/GR-` | Disable RTTI (drops `type_info` vtable / CRT support) |
| `/Gs9999999` | Disable `_chkstk` calls for large frames (CRT symbol) |
| `/std:c++20` | Enable `decltype`, `if constexpr`, designated initializers |
| `/D_HAS_EXCEPTIONS=0` | Prevent STL from emitting throw/try/catch machinery |

Debug uses `/Zi /MTd /D_DEBUG /EHsc` — real symbols, static debug CRT, and re-enabled exceptions for the STL-heavy mock.

## 2. Architecture

### 2.1 Entry Point & Top-Level Flow

The `go` function (`adwsldap.cpp:3103-3223`) is a straightforward "parse args -> do work -> print" pattern with no token juggling.

1. **Argument unpacking** (3105-3115): `BeaconDataParse` + 7 sequential `BeaconDataExtract` pull the fields the aggressor packed with `bof_pack "zzzzzzz"` — `ip`, `domain`, `user`, `pass`, `query`, `attrs`, `dn` (note: `dn` is extracted but never used).
2. **Attribute list parse** (3117-3137): comma-splits `attrs_str` in place into up to 64 pointers with a `NULL` sentinel; `attrs` is set to `NULL` if empty, triggering the no-attributes SOAP template.
3. **DC autoresolve** (3139-3150): if `ip == "NULL"`, dynapi-loads `Netapi32!DsGetDcNameA` and pulls `DomainControllerAddress+2` (skips the leading `\\`). Fails with `BeaconPrintf("Cant Find DC IP Address...")` on error.
4. **Connect** (3151-3152): `adws_connect(ip, ip, domain, user, pass, "Enumeration", 120000)` — builds `AdwsClient`, connects to 9389, initializes NTLM, runs the MC-NMF preamble/upgrade/NNS auth handshake (`adws_connect` at 2173-2231).
5. **Enumerate** (3154-3156): `adws_enumerate` (2644) sends WS-Enumeration `Enumerate` then loops `Pull` requests, decodes NBFSE responses back to XML, walks `Items`, `parse_object_node` builds an `AdwsObject`, and `collect_callback` (2950) accumulates and de-duplicates into an `AdwsResult`.
6. **Pretty-print** (3158-3221): iterates `result.objects`, prints `[*] Object N`, pads attribute names to 30 chars, decodes base64 `objectSid` via `adws_parse_sid` (3080) and `objectGUID` via `adws_parse_guid` (3063), emits via `BeaconPrintf(CALLBACK_OUTPUT, ...)`.
7. **Teardown** (3222): `adws_close` closes the socket, frees NTLM handles and buffers.

### 2.2 Major Subsystems

| Subsystem | Lines | Purpose |
|---|---|---|
| Static dictionary + primitives | 46-395 | `kStaticDict` (WS-* names/URIs), `adws_strlen/memcpy/memset/strcasecmp`, `Buf` dynamic byte buffer, LEB128 varint, base64, XML entity escape/unescape, xorshift64 UUIDv4 |
| Winsock TCP transport | 397-496 | `tcp_connect` non-blocking with `select` timeout; `tcp_send_all`/`tcp_recv_exact` framed I/O |
| SSPI / NTLM | 498-676 | `NtlmCtx`, `ntlm_init`, `ntlm_get_token` (SSPI loop), `ntlm_seal`/`ntlm_unseal` |
| NNS session | 678-808 | `NnsCtx` layers NTLM handshake framing (msg ids 0x14/0x15/0x16) and sealed data records |
| NMF framer | 810-960 | `NmfCtx` drives preamble: Version -> Mode -> Via -> KnownEncoding -> UpgradeRequest -> NNS auth -> PreambleEnd/Ack; then `SizedEnvelope (0x06)` frames |
| NBFSE decoder | 963-1638 | `NbfseReader` inband dict + node/attr/value opcode tables (~30 primitive text opcodes) |
| NBFSE encoder | 1640-1973 | `XmlEnc` mini-tokenizer + `nbfse_encode_xml` reverse tables |
| XML utility parser | 1976-2043 | `xml_find_tag`, `xml_get_text`, `check_soap_fault` — linear scanners |
| ADWS SOAP templates + client | 2045-2451 | `AdwsClient`/`AdwsObject`/`AdwsResult` types + 9 fixed WS-* envelope templates |
| Response parsing | 2500-2626 | `parse_object_node` walks `<addata:*>` attributes |
| Enumerate / Pull loop | 2644-2948 | Full WS-Enumeration state machine with continuation handling |
| Collect + de-dup | 2950-3057 | Merges objects sharing a `distinguishedName`, grows geometrically |
| SID / GUID formatting | 3061-3100 | Canonical string decoders |
| Entry + output | 3103-3223 | `go` |

### 2.3 Dynamic API Resolution

Beacon resolves external symbols named `MODULE$FUNCTION` at load time. `adwsldap.cpp` declares only KERNEL32 imports through this mechanism (lines 22-29):

```
KERNEL32$LoadLibraryA, KERNEL32$GetProcAddress, KERNEL32$OutputDebugStringA,
KERNEL32$GetProcessHeap, KERNEL32$HeapAlloc, KERNEL32$HeapFree
```

Everything else is resolved at runtime via `KERNEL32$GetProcAddress(KERNEL32$LoadLibraryA("dll"), "Func")` — a second-stage DFR that keeps the COFF import table minimal.

| Module | Functions | Source lines |
|---|---|---|
| kernel32.dll | GetTickCount | 379 |
| Ws2_32.dll | WSAStartup, getaddrinfo, freeaddrinfo, socket, connect, send, recv, select, setsockopt, closesocket, ioctlsocket | 438-455, 480, 489 |
| secur32.dll | AcquireCredentialsHandleA, InitializeSecurityContextA, EncryptMessage, DecryptMessage, QueryContextAttributesA, DeleteSecurityContext, FreeCredentialsHandle | 539-672 |
| Netapi32.dll | DsGetDcNameA | 3141 |
| Beacon | BeaconDataParse, BeaconDataExtract, BeaconVirtualAlloc, BeaconVirtualFree, BeaconPrintf | beacon.h |

The `DFR`/`DFR_LOCAL` macros in `base/helpers.h` emit `DECLSPEC_IMPORT decltype(f) MODULE$f;` in release and `decltype(f) *MODULE$f = f;` in `_DEBUG`, so the same source compiles both as a BOF and as a normal linked EXE.

## 3. Protocol Implementation

### 3.1 The ADWS Stack

```
+----------------------------------------------------------+
|  L7   WS-Enumeration / WS-Transfer verbs                 |
|       Enumerate / Pull / Release / Get / Put / Delete /  |
|       Create / Move templates                            |
+----------------------------------------------------------+
|  L7a  SOAP 1.2 Envelope + WS-Addressing                  |
|       ADWS dialect: adlq:LdapQuery / adlq:Filter         |
+----------------------------------------------------------+
|  L6   MC-NBFS/NBFSE (.NET Binary XML)                    |
|       Encoder nbfse_encode_xml @1804, decoder @1620      |
|       In-band dict @1008, static dict kStaticDict @46    |
+----------------------------------------------------------+
|  L5   MC-NMF framing                                     |
|       SizedEnvelope(0x06) + VarInt length                |
+----------------------------------------------------------+
|  L4   MS-NNS records                                     |
|       [u32-LE size][sig][ciphertext] data +              |
|       [msg_id|1|0|len_hi|len_lo|token] handshake         |
+----------------------------------------------------------+
|  L3   SSPI NTLM Sign/Seal via EncryptMessage             |
|       ntlm_init @511, ntlm_get_token @550                |
|       NOTE: no Schannel / no TLS anywhere                |
+----------------------------------------------------------+
|  L1/2 Raw TCP -> DC:9389 (WinSock 2.2)                   |
+----------------------------------------------------------+
```

### 3.2 .NET Binary XML Encoding (MC-NBFS)

Transport is `KnownEncoding = 0x08` — SOAP 1.2 NBFSE with an in-band dictionary (chosen at `nmf_connect` line 885: `NMF_ENC_SOAP12_NBFSE`).

- **`kStaticDict[]` (46-77)** — hard-coded MC-NBFS static dictionary of well-known WS-* URIs and SOAP names (`Envelope`, `Header`, `Action`, `To`, `MessageID`, `ReplyTo`, `Fault`, plus addressing/schema namespaces). Even indices (0x000, 0x002, ...) mean static dictionary; odd indices mean session/in-band. Rule enforced in `nbfse_dict_lookup` (1038-1047): `if (idx % 2 == 0) look in kStaticDict else idx>>1 in in-band table`.
- **In-band dictionary** — every NBFSE payload starts with a VarInt-length blob of NUL-separated strings; `nbfse_read_inband_dict` (1008) parses that blob into `r->dict[]`. The encoder emits an empty in-band dict (leading `0x00` at line 1805 = VarInt zero) and relies purely on `kStaticDict` for compression.
- **Decoder**: `nbfse_decode` (1620) -> `nbfse_decode_node` (1534) for element opcodes (`0x40` short-string, `0x42` dict-ref, `0x44-0x5D` prefixed dict-ref `a:`..`z:`), `nbfse_decode_attr` (1404) for attributes (`0x04-0x0B` including xmlns forms), `nbfse_decode_value` (1051) for text opcodes: `0x80/0x82` ZeroText/OneText, `0x84/0x86` FALSE/TRUE, `0x88-0x8E` Int{8,16,32,64}Text, `0x98/0x9A/0x9C` Chars{8,16,32}Text, `0xAA/0xAE` DictionaryText, `0xAC/0xB0` UniqueIdText -> `urn:uuid:...`, `0xA0/0xA2` Bytes{16,32}Text -> base64.
- **Encoder** `nbfse_encode_xml` (1804): hand-rolled XML tokenizer emitting element/attr opcodes with dictionary shortcuts. `enc_emit_text` (1760) does two magic collapses: `urn:uuid:...` -> single `0xAC` + 16 GUID bytes with Windows byte-order swap (1769-1775), and a whole-string static-dict hit -> `0xAA + varint`.

### 3.3 WS-Enumeration Operations

All SOAPActions live in the `a:Action` header of each template — this is pure SOAP-over-NMF, there is no HTTP.

| Op | Template | SOAPAction | `a:To` endpoint |
|----|----------|------------|-----------------|
| Enumerate (with attrs) | `kEnumTpl` @2246 | `.../ws/2004/09/enumeration/Enumerate` | `.../Windows/Enumeration` |
| Enumerate (no attrs) | `kEnumTplNoAttr` @2278 | same | `.../Windows/Enumeration` |
| Pull | `kPullTpl` @2306 | `.../ws/2004/09/enumeration/Pull` | `.../Windows/Enumeration` |
| Release | `kReleaseTpl` @2329 | `.../ws/2004/09/enumeration/Release` | `.../Windows/Enumeration` |
| Get | `kGetTpl` @2348 | `.../ws/2004/09/transfer/Get` | `.../Windows/Resource` |
| Put (modify) | `kPutTpl` @2371 | `.../ws/2004/09/transfer/Put` | `.../Windows/Resource` |
| Delete | `kDeleteTpl` @2392 | `.../ws/2004/09/transfer/Delete` | `.../Windows/Resource` |
| Create | `kCreateTpl` @2410 | `.../ws/2004/09/transfer/Create` | `.../Windows/ResourceFactory` |
| Move | `kMoveTpl` @2432 | `.../ws/2004/09/transfer/Put` | `.../Windows/Resource` |

The `a:To` endpoint is picked by the `resource` argument to `adws_connect` (2179), forming the URI `net.tcp://{fqdn}:9389/ActiveDirectoryWebServices/Windows/<resource>`. That URI is announced during the NMF preamble in the Via record (`NMF_VIA` byte `0x02`) at 874-882. Each request also carries `<ad:instance>ldap:389</ad:instance>` to tell ADWS which backend LDAP instance to talk to.

`adws_enumerate` (2644) drives the state machine: send Enumerate -> pull `EnumerationContext` (`xml_get_text(resp, "EnumerationContext")` @2700) -> loop `Pull` requests until `<EndOfSequence/>` is seen (`xml_find_tag(presp, "EndOfSequence"...)` @2772) -> `Release` if aborted early (2937).

### 3.4 Authentication (SPNEGO / NTLM / Kerberos)

There is no TLS/Schannel in this file. Despite the `ISC_REQ_*` constants defined at lines 113-117, the code never uses `SCHANNEL_CRED`, never does a stream handshake, and never calls `EncryptMessage` in TLS mode. Confidentiality and integrity come from NTLM sign-and-seal. The SSPI package name is literally `"NTLM"` at `ntlm_init` line 537 — not `Negotiate`/SPNEGO, not Kerberos, no `gss_wrap_iov`/`mechListMIC`. This is a significant distinguishing behaviour: legitimate ADWS clients (WCF `NetTcpBinding` under `Microsoft.ActiveDirectory.Management`) default to Negotiate/Kerberos.

Sequence (`nns_authenticate` @715):

1. **NMF preamble** (plaintext TCP) at `nmf_connect` (869):
   `Version(0x00,1,0)` -> `Mode(0x01, 0x02=Duplex)` -> `Via(0x02, "net.tcp://.../Windows/{resource}")` -> `KnownEncoding(0x03, 0x08=SOAP12-NBFSE)` -> `UpgradeRequest(0x09, "application/negotiate")` (889) -> wait for `UpgradeResponse(0x0A)` (900).
2. **NNS handshake loop** — after upgrade, `nns_authenticate` calls `ntlm_get_token(NULL,0)` to produce NTLM Type 1 (Negotiate), wraps it in a `[0x16 IN_PROGRESS][01][00][len_hi][len_lo][token]` handshake record (`nns_send_handshake` @695), then loops receiving `0x16 IN_PROGRESS` challenges and feeding them back into `InitializeSecurityContextA` (597), until the server sends `0x14 NNS_DONE` (683/727) or `0x15 NNS_ERROR`.
3. On completion `ntlm_get_token` calls `QueryContextAttributes(SECPKG_ATTR_SIZES)` (616) to learn `cbSecurityTrailer` — the fixed prefix length for every subsequent sealed record.
4. **PreambleEnd(0x0C)** goes through the authenticated NNS layer (909); server replies **PreambleAck(0x0B)** (913). From here every `nmf_send_envelope`/`nmf_recv_envelope` goes through `nns_send`/`nns_recv`: `[sig(cbSecurityTrailer)] [ciphertext]` produced by `EncryptMessage`/`DecryptMessage` with a monotonic `send_seq`/`recv_seq` counter.

**Creds vs current-token** — `ntlm_init` (511) branches on the literal string `"NULL"` for username (524, 541): `"NULL"` -> `AcquireCredentialsHandleA(pAuthData=NULL)` (542), reusing the current thread/process token. Otherwise fills a `SEC_WINNT_AUTH_IDENTITY_A` with ANSI domain/user/password (528-535) and passes it as `pAuthData` (545). The `target_name` fed to `InitializeSecurityContext` is `"host/<fqdn>"` (519-521).

### 3.5 LDAP Filter & Attribute Serialization

The LDAP filter never leaves the wire in binary LDAP form; it is embedded verbatim as text inside the SOAP body inside `<wsen:Filter Dialect=".../Dialect/LdapQuery">`. From `kEnumTpl` (2261-2270):

```xml
<s:Body xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration"
        xmlns:adlq="http://schemas.microsoft.com/2008/1/ActiveDirectory/Dialect/LdapQuery">
  <wsen:Enumerate>
    <wsen:Filter Dialect="http://schemas.microsoft.com/2008/1/ActiveDirectory/Dialect/LdapQuery">
      <adlq:LdapQuery>
        <adlq:Filter>{query}</adlq:Filter>
        <adlq:BaseObject>{baseobj}</adlq:BaseObject>
        <adlq:Scope>{scope}</adlq:Scope>
      </adlq:LdapQuery>
    </wsen:Filter>
    <ad:Selection Dialect=".../XPath-Level-1">{attributes}</ad:Selection>
  </wsen:Enumerate>
</s:Body>
```

The user's raw RFC-4515 string (e.g. `(&(objectClass=user)(sAMAccountName=admin*))`) is substituted into `{query}` by `tpl_fill` (2683). `adws_enumerate` (2666/2678) defaults `ldap_filter` to `"(objectClass=*)"` if NULL. `Scope` is hard-coded to `"Subtree"` (2659). The attribute list is built by `build_attr_list` (2456) into repeated `<ad:SelectionProperty>addata:<name></ad:SelectionProperty>` under the XPath-Level-1 dialect.

That XML runs through `nbfse_encode_xml` (1804), which treats the filter as ordinary element text — going out either as a `Chars8/16/32Text` opcode (`0x98/0x9A/0x9C`, `enc_emit_text` @1791-1802) or, if the whole string matches a `kStaticDict` entry, as `DictionaryText 0xAA + varint`. XML entities are re-escaped on the way in and unescaped on the way out (`xml_escape_str` @323, `xml_unescape_inplace` @335). The DC's ADWS LDAP-dialect handler does the actual filter parsing.

## 4. BOF Integration

### 4.1 Beacon API Surface

`adwsldap.cpp` uses a minimal slice of Beacon's exported API:

- `BeaconDataParse` — line 3107
- `BeaconDataExtract` — 3109-3115
- `BeaconPrintf(CALLBACK_OUTPUT, ...)` — 3147 (DC error), 3219 (result dump), commented debug at 663
- `BeaconVirtualAlloc`/`BeaconVirtualFree` — via `adws_alloc`/`adws_free` (213/217)

Not used: `BeaconOutput`, `BeaconGetSpawnTo`, `BeaconGetValue`/`BeaconAddValue`, `BeaconUseToken`/`BeaconRevertToken`, `BeaconIsAdmin`, `BeaconInformation`. Pure "parse args, do work, print" — no token juggling or persistent state.

### 4.2 Aggressor Script (adws.cna)

- `beacon_command_register("adwsldapsearch", ...)` (1-21) registers the command and help text.
- `alias adwsldapsearch { ... }` (23) is the handler. It loads the compiled BOF via `openf`/`readb` on `adwsldap.x64.o` (26-35). Only the x64 variant; no x86 selection.
- Lines 52-87 implement a custom argv parser that walks tokens, treating each `--flag` and gluing every non-flag token until the next `--` as the value — that is how a query like `--query (&(objectClass=user)(cn=A B))` survives spaces without quoting.
- Sentinel string `"NULL"` defaults `ip/username/password` (44-47).
- `bof_pack($1, "zzzzzzz", $ip, $domain, $username, $password, $query, $attributes, $dn)` (94) packs seven strings in the fixed order matching `go`'s seven `BeaconDataExtract` calls.
- `beacon_inline_execute($1, $data, "go", $args)` (95) tells Beacon to load the COFF and jump to `go`.

### 4.3 Mock Harness (base/mock.cpp) — Standalone Debug Mode

The mock lets the BOF run as a standalone `.exe` under a debugger without Beacon.

- `mock.cpp:14-16` — under `_DEBUG`, strips `DECLSPEC_IMPORT` so `beacon.h`'s prototypes become local definitions.
- `BeaconDataParse` / `BeaconDataExtract` / `BeaconDataInt` reimplemented on 433-479, honoring the same big-endian length prefix (`swapEndianness` @25) that real Beacon uses.
- `BeaconPrintf` (406) becomes `printf` plus an in-memory `outputs` vector (`bof::output::addEntry`) for test assertions.
- `BeaconOutput`, `BeaconFormat*`, `BeaconVirtualAlloc`, `BeaconOpenProcess`, etc. wire to Win32 equivalents (645-706).
- Unimplemented ops (`BeaconUseToken`, `BeaconGetSpawnTo`, `BeaconInjectProcess`, `BeaconSpawnTemporaryProcess`, ...) print `"Not implemented: <fn>"` (527-567).
- `mock.h:229 runMocked<T...>(entry, args...)` allocates a mock `BEACON_INFO` (via `setupMockBeacon`, `mock.cpp:181`, which VirtualAllocs fake `.text/.rdata/.data/.pdata/.reloc` sections at 0x1000 each to imitate the reflective loader), packs args with `BofData::pack`, and calls `go`.
- `mock_syscalls.cpp` mirrors Beacon 4.11's `BeaconGetSyscallInformation` by walking `ntdll` exports and scraping SSNs (`FindSyscallNumber` pattern `4c 8b d1 b8`, line 62).
- `adwsldap.cpp:3229` contains `#if defined(_DEBUG) && !defined(_GTEST) int main(...)` for the debug entry.

### 4.4 Build System

Two-profile Makefile as described in section 1.3. Notable details:

- Release output renamed to `*.x64.o` under `..\x64\Release\` — this filename is what `adws.cna` loads.
- Debug output compiles alongside `base/mock.cpp` and links to `.exe`.
- `boflint.py` runs after every `.obj` build with `--logformat vs --loader cs` — checks unresolved externs, TLS usage, and unhandled COFF relocation types that CS's linker can't apply.

## 5. OPSEC & Detection Surface

### 5.1 Static IOCs

Every WS-Addressing / SOAP / MS-ADWS namespace lives in the BOF as plaintext ASCII in `kStaticDict` (46-77) and in the five hardcoded SOAP envelope templates (2247-2390). None are XOR/RC4 obfuscated.

| Line | String |
|---|---|
| 49 | `http://www.w3.org/2003/05/soap-envelope` |
| 50 / 75 | `http://schemas.xmlsoap.org/ws/2004/08/addressing` |
| 2192 | Port literal `9389` |
| 2213 | `net.tcp://` + `:9389/ActiveDirectoryWebServices/Windows/` |
| 2250 | `xmlns:addata="http://schemas.microsoft.com/2008/1/ActiveDirectory/Data"` |
| 2255 | `.../ws/2004/09/enumeration/Enumerate` |
| 2259, 2291 | `.../Windows/Enumeration` |
| 2262 | `xmlns:adlq="http://schemas.microsoft.com/2008/1/ActiveDirectory/Dialect/LdapQuery"` |
| 2312 | `.../ws/2004/09/enumeration/Pull` |
| 2335 | `.../ws/2004/09/enumeration/Release` |
| 2357 | `.../ws/2004/09/transfer/Get` |
| 2361, 2384 | `.../Windows/Resource` |
| 889 | `application/negotiate` (character-array, still visible in strings.exe output) |
| 537 | NTLM package name `{'N','T','L','M',0}` (char-array, appears as `NTLM` in `.rdata`) |
| Various | `KERNEL32$LoadLibraryA`, `KERNEL32$GetProcAddress`, `KERNEL32$HeapAlloc`, `KERNEL32$OutputDebugStringA` — DFR-style symbols visible in COFF |
| 439-489, 539-672 | Plaintext `"Ws2_32.dll"`, `"secur32.dll"`, `"AcquireCredentialsHandleA"`, `"InitializeSecurityContextA"`, `"EncryptMessage"`, `"DecryptMessage"`, `"QueryContextAttributesA"`, `"DeleteSecurityContext"`, `"FreeCredentialsHandle"` |
| 379 | `"kernel32.dll"` + `"GetTickCount"` |

The verbose 32-entry static dictionary matches SOAPHound almost byte-for-byte — a YARA rule for the tuple of indices `{0x000, 0x002, 0x004, 0x04E, 0x006, 0x008, 0x00A, 0x00C, 0x00E...}` in an unsigned x64 PE will find this and every fork. NTLM (not Negotiate) on 9389 is itself a distinguishing static IOC.

### 5.2 Network Fingerprint

- **Destination**: TCP/9389 on a DC (server SPN `HOST/dc.<domain>`).
- **No TLS, no SNI.** First bytes on the wire: `00 01 00 | 01 02 | 02 <varint> "net.tcp://<fqdn>:9389/ActiveDirectoryWebServices/Windows/Enumeration" | 03 08 | 09 15 "application/negotiate"` -> then NTLM `NTLMSSP\x00\x01...` NEGOTIATE token. That whole preamble is a copy-paste Suricata/Zeek signature.
- Once auth completes, traffic is NNS-wrapped (`4-byte LE size + sig + ciphertext`) but the packet framing and record type `0x06 <varint size> ...` remains observable and is unlike anything else on that port.
- No HTTP `User-Agent`, no `SoapAction` HTTP header — payload lives inside `<a:Action>` in binary XML, so HTTP-oriented sensors miss it; flow-level sensors catch it.
- Content-type by KnownEncoding `0x08` (NBFSE) is implicitly `application/soap+msbin1`, rare from non-.NET-Framework clients on this port.

### 5.3 Behavioral Indicators

- **DsGetDcNameA** path (typedef @152, ptr @423) triggers a Netlogon DC-locator DNS/CLDAP burst (LDAP ping UDP/389 + `_ldap._tcp.dc._msdcs.<domain>` DNS SRV) from the beacon-injected process, often from a non-domain process context.
- **Auth flow**: SSPI `AcquireCredentialsHandleA("NTLM", OUTBOUND)` -> `InitializeSecurityContextA(target="host/<fqdn>")` (601) -> `EncryptMessage`/`DecryptMessage` over raw TCP. NTLM-only on 9389 is unusual; legitimate AD cmdlets negotiate Kerberos and generate 4769 TGS events rather than 4624/4776 NTLM logons.
- **LDAP filter contents** ship verbatim inside `<wsen:Filter>` (2264, 2296). Decrypted NBFSE payloads (post-mortem lsass or DC-side logging) reveal filters like `(memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins,...)` — the classic SOAPHound recursive query.
- **Session shape**: one `Enumerate` + repeated `Pull` + `Release` SOAP actions, always to `/Windows/Enumeration`, then optional `Get` to `/Windows/Resource` — matches the SOAPHound state machine 1:1.
- **Dynamic library loads**: `Ws2_32.dll` and `secur32.dll` are `LoadLibraryA`'d repeatedly (see code-quality section — resolved on every send/recv call) from a beacon-injected process.

### 5.4 Comparison to Related Tools

| Tool | Transport / Port | Auth | Distinguishing feature vs ADWS-BOF |
|---|---|---|---|
| **SOAPHound** (.NET) | ADWS 9389 | WCF `NetTcpBinding`, negotiates SPNEGO/Kerberos by default | ADWS-BOF hardcodes NTLM — much rarer on 9389 |
| **BridgeHead / SOAPHound.BOF / bofhound** | ADWS 9389 | Similar hand-rolled NBFSE | Same `kStaticDict` YARA signature hits all forks |
| **ldapsearch BOF (TrustedSec)** | LDAP 389/636 via `Wldap32!ldap_*` | Kerberos/NTLM through Wldap | ADWS-BOF never touches `Wldap32.dll` even though LDAP filters are on the wire |

**Rationale for ADWS today**: LDAP 389/636 is heavily inspected — Sysmon 22, ETW `Microsoft-Windows-LDAP-Client`, DC-side EventID 1644 query logging, and Defender for Identity signatures. ADWS on 9389 historically has no equivalent client-side ETW provider, no built-in LDAP filter logging enabled, and Defender for Identity coverage has only recently added ADWS-specific detections (2023+). Blue teams rarely enable AD DS field engineering diagnostic logging, so the query surface is quieter — for now.

### 5.5 Suggested Blue-Team Detections

- **Sysmon 3 (NetworkConnect)**: outbound `DestinationPort=9389` where `Image` is not `powershell.exe`, `pwsh.exe`, `mmc.exe`, a process hosting `Microsoft.ActiveDirectory.Management.dll`, or `dsac.exe`. High fidelity.
- **Sysmon 22 (DnsQuery)**: `_ldap._tcp.dc._msdcs.<domain>` immediately followed by 9389 flow from same PID.
- **Windows Security 4624/4776 on DC**: LogonType 3, AuthenticationPackage=`NTLM`, TargetService starts with `host/` — filter for source workstation reaching 9389.
- **AD DS field engineering diagnostic logging** — set `HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics\15 Field Engineering=5`; Event 1644 will then show the LDAP filter served through ADWS. Alert on `1.2.840.113556.1.4.1941` matching-rule-in-chain.
- **Defender for Identity**: enable "Suspicious ADWS activity" / SOAPHound analytics (2023+).
- **ETW providers**:
  - `Microsoft-Windows-ADWS` on DC — logs incoming Enumerate/Pull requests.
  - `Microsoft-Windows-NTLM` — outbound NTLM to `host/dc.*` SPN.
  - Kernel-Process ETW-TI for `secur32.dll` late-binding from a BOF-injected page.
- **Network sensor rule (Zeek/Suricata)**: TCP/9389 with byte 0 of first segment `== 0x00` and byte 3 `== 0x01`, followed within 3 packets by ASCII `application/negotiate` — near-zero false positive.
- **YARA on beacon dumps / staged BOF**: literals `ActiveDirectoryWebServices/Windows/Enumeration` AND `Dialect/LdapQuery` AND `application/negotiate` in the same object.
- **Deception**: honey object in AD (fake `Domain Admins` member) — any recursive `memberOf:...1941` query hitting the honey CN is immediately actionable.

## 6. Code Quality Review

### 6.1 Structural Assessment

The 3271-line single translation unit violates the `<500 lines per file, <100 lines per function` guidance:

| Function | Line range | Notes |
|---|---|---|
| `nbfse_decode_value` | 1051-1400 (~350) | Enormous chained `else-if` opcode table; duplicated cases (see 6.5) |
| `adws_enumerate` | 2644-2948 (~305) | Deep nesting (5-6 levels), heavy state |
| `nbfse_encode_xml` | 1804-1973 (~170) | Nested XML lexer |
| `parse_object_node` | 2501-2614 (~114) | Manual XML depth walker |
| `collect_callback` | 2950-3057 (~108) | Nested realloc chains |
| `go` | 3103-3223 (~120) | Entry point does too much |
| `tcp_connect` | 438-477 (~40) | Loads 11 Ws2_32 exports inline |

A modular split — `nbfse/`, `nmf/`, `nns/`, `ntlm/`, `soap/`, `ldap/` — would substantially aid maintenance and let subsystems be reviewed independently.

### 6.2 Memory & BOF Safety

Confirmed issues:

- **65 KB heap leaks per call** in `ntlm_get_token` (L556 allocates 65536 via `KERNEL32$HeapAlloc`, never `HeapFree`'d) and `nmf_read_byte` (L840 same pattern per refill). A large enumeration leaks hundreds of MB from the beacon process heap.
- **Unchecked `HeapAlloc`/`adws_alloc` returns**: L556, L840, L2189-2190 (`c->fqdn`/`c->resource`), L2543-2544, L2595-2596. NULL-deref crashes the beacon process.
- **`adws_connect` error-path leaks** at L2192 and L2196: on `tcp_connect` or `ntlm_init` failure, `c->fqdn`/`c->resource` are leaked and `ntlm_free` is not invoked.
- **Off-by-one in `nbfse_decode_node`** (L1553-1556, L1583): `llen >= sizeof(elem_utf8)` check does not account for the `plen + 1 +` prefix — writes at `elem_utf8[plen+1+i]` can overflow the 128-byte buffer if `plen + 1 + llen >= 128`. Reachable from any server that speaks NBFSE.
- **`identity = (SEC_WINNT_AUTH_IDENTITY_A)NULL;`** at L525 — casting NULL to a struct type; undefined semantics even if it compiles.
- **`pDCI` handling at L3144**: dereferences `DomainControllerAddress+2` with no NULL check on `pDCI` and never calls `NetApiBufferFree`.
- **Mixed heap owners**: `BeaconVirtualAlloc/BeaconVirtualFree` (in `adws_alloc`/`adws_free`) vs `KERNEL32$HeapAlloc`. Not corrupting today (buffers aren't cross-freed) but the leaks make the risk latent.
- **`typedef size_t` at L43** redefines a stdlib type; collides silently with the `<Windows.h>` include's ucrt `size_t`. Works on x64 because both resolve to `unsigned long long`, but fragile.
- **Positive**: no CRT calls (`memcpy`/`memset`/`strlen` all replaced by `adws_*`); depth cap in NBFSE decoder (L1535 `depth > 64`); size caps (L1152 1 MB, L1164 4 MB); SSPI sequence numbers tracked (`send_seq`/`recv_seq` L507-508); `varint_encode`/`decode` correctly bounds shift at 35 bits; `Buf` grow-by-2x is textbook.
- **OPSEC/perf**: `LoadLibraryA` + `GetProcAddress` are re-invoked inside `tcp_send_all`/`tcp_recv_exact`/`nmf_read_byte` (L439-455, L480, L489) — resolved on every call. Massive noise and cost.

### 6.3 Error Handling

- L462, L461, L470, L474, L475 — `pfn_connect`/`ioctlsocket`/`setsockopt` return codes ignored.
- L612 `buf_append` on `ntlm_get_token` early-return leaves `out_buf` leaked.
- L744-746 `ntlm_seal` failure frees `sealed` but the sealed buffer state on partial failure is undefined by SSPI — should zero.
- L940 NMF Fault path: `for (u32 i=0;i<sz && sz<65536;i++)` compares `sz<65536` inside the loop; if server sends `sz > 65536` the fault body is skipped, desynchronizing the stream.
- L665 `ntlm_unseal` returns FALSE on decrypt failure but `nns_recv_packet` (L769) does not distinguish — corrupt/replayed packet silently terminates the session.
- No path calls `ntlm_free` on early-fail branches of `adws_connect` other than L2225 (see 6.2).

### 6.4 Notable Strengths

- Custom CRT replacements (`adws_memcpy/memset/strcmp/strcasecmp/strlen`) are correct and audit-friendly.
- Dynamic `Buf` abstraction with geometric grow-by-2x reserve (L241).
- Correct 35-bit varint bounds (`varint_encode` L265, `varint_decode` L274).
- NBFSE decoder DoS resistance: recursion depth cap (L1535), byte-size caps (L1152, L1164).
- SSPI monotonic seq numbers per MS-NNS spec (L507-508).
- xorshift64 UUIDv4 (L375) with `GetTickCount` seed — pragmatic given no `RtlGenRandom` available.
- BOF SDK integration is clean: minimal Beacon API surface, standalone mock harness, boflint post-build.

### 6.5 Priority Fix List

1. **Free the 64 KB heap allocations in `ntlm_get_token` (L556) and `nmf_read_byte` (L840).** Add NULL-checks on the `HeapAlloc` returns.
2. **Fix `adws_connect` error-path leaks (L2192, L2196).** Free `c->fqdn` and `c->resource`, and call `ntlm_free` on the tcp_connect success / ntlm_init failure branch.
3. **Bound-check `nbfse_decode_node` element buffer writes at L1553-1556 and L1583.** Off-by-one overflow into 128-byte `elem_utf8` is reachable from any NBFSE peer.
4. **Stop re-resolving Ws2_32 exports on every send/recv/read** (L439-455, L480, L489, L848). Resolve once in `adws_connect`. Drops per-call `LoadLibraryA` IOCs and improves throughput.
5. **Remove duplicate opcode cases in `nbfse_decode_value`** (`0xA0/0xA2/0xA4/0xA6/0xA8/0xAA` appear at both L1150+ and L1242+; L1204 vs L1266). The second block is unreachable dead code that misleads maintenance.
6. **Remove `_DEBUG` hardcoded credentials at L3233** (`192.168.1.100`, `lab.local`, `administrator`, `password`).
7. **Fix corrupt hex table `"0123456789AB CDEF"` at L2147** (extraneous space; fortunately only used in dead debug code).
8. **`NetApiBufferFree(pDCI)`** at L3143 and NULL-check before dereference.
9. **Clean up dev leftovers**: L456 `INT ddfsdf = pfn_getaddrinfo(...)` placeholder name; L2131-2138, L2143-2153, L2753-2770 hex/text formatting loops that build 200-400 byte chunks with no output (BeaconPrintf commented out) but still execute per response.
10. **Consolidate string obfuscation**: apply at minimum compile-time XOR to the SOAP namespaces and `application/negotiate` literal to defeat naive YARA/`strings`.

## 7. TODO / Roadmap (from README)

The README lists a TODO list that recorded the following planned improvements (paraphrased from the source overview; verify against `README.md` before publication):

- Automatic DC IP resolution — **completed** (commit `8a20017 automatic resolution of DC IP`).
- Support for additional WS-Transfer verbs (Put/Delete/Create/Move) — templates present at 2371-2450 but not wired into the aggressor command; only Enumerate/Pull/Release/Get are user-facing.
- Kerberos/SPNEGO authentication — currently hardcoded to NTLM (`ntlm_init` L537).
- Additional attribute decoders (currently only `objectSid` and `objectGUID` are pretty-printed; other well-known binary attributes such as `objectSecurityDescriptor` and `msDS-KeyCredentialLink` are emitted as raw base64).
- Result output via `BeaconOutput` (structured) rather than `BeaconPrintf` (line-oriented).
- x86 build variant (currently only `.x64.o` is loaded by the CNA).

## 8. Conclusion

ADWS-BOF is a functionally complete, technically ambitious port of the ADWS reconnaissance stack into a Cobalt Strike BOF, and it delivers on its core value proposition: an operator can enumerate Active Directory from a beacon-injected process over TCP/9389 without touching `Wldap32.dll` or generating the LDAP-client telemetry that mature blue teams have learned to key on. The implementation demonstrates deep familiarity with the underlying protocols — MC-NMF preambling, MS-NNS record framing, SSPI sign-and-seal semantics, and the MC-NBFSE binary XML dictionary tables are all implemented from scratch and largely correctly, including sensible DoS defences (recursion depth cap, size caps) and monotonic sequence numbering. The BOF integration is textbook: minimal Beacon API surface, dynapi-resolved secondary imports, a functional standalone mock harness, and a `boflint`-checked build. The aggressor script's argv parser is a nice touch, letting operators paste LDAP filters with spaces without quoting gymnastics.

Where the tool falls short is the OPSEC gap between the technique and its realization. Every WS-* namespace, every SOAP action URL, and the literal `application/negotiate` upgrade string sit in `.rdata` as plaintext ASCII, making the compiled object trivially fingerprintable with `strings` or a 30-second YARA rule. The static dictionary is nearly byte-identical to SOAPHound. The choice to hardcode the SSPI package to `"NTLM"` — likely because it avoids the SPN prefetch complexity of Negotiate — is itself an anomaly that distinguishes this traffic from any legitimate ADWS client on the wire. Combined with dynamically loading `Ws2_32.dll` and `secur32.dll` on every send/recv call and a lingering `KERNEL32$OutputDebugStringA` DFR label, the ambient signal is significant. Layered on top are real memory bugs — 64 KB heap leaks in the SSPI loop and NMF byte reader, an off-by-one overflow reachable from any NBFSE peer, and error-path resource leaks in the connect sequence — that make the BOF potentially unreliable across long-running enumerations and vulnerable to a hostile ADWS response.

For defenders, the takeaway is that "quiet" is relative: ADWS is quiet only against sensors that were never pointed at it. The five detection layers proposed in section 5.5 — Sysmon 3/22 on port 9389, DC-side 4624/4776 NTLM logons with `host/` SPN, NTDS Field Engineering diagnostic Event 1644, Defender for Identity's ADWS analytics, and a Zeek/Suricata rule on the deterministic MC-NMF preamble bytes — can catch every currently-shipping variant of this tool without requiring any change on the client side. Enabling one or two of these is a low-cost, high-value hardening step for any environment where LDAP was already being monitored, and it removes ADWS as a stealth alternative for SOAPHound-family tooling.
