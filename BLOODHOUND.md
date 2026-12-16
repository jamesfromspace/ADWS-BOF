# BloodHound CE Ingestion from ADWS-BOF

Convert `adwsldapsearch` output into BloodHound CE-compatible JSON using [bofhound](https://github.com/coffeegist/bofhound).

## Prerequisites

- Latest `adws.cna` loaded and `x64/Release/adwsldap.x64.o` built (see [README.md](README.md)).
- Beacon logs accessible to your Linux/WSL host (`bofhound` reads the CS log directory).
- Python 3.10+ with `pip install bofhound` (v0.2.1+ for BloodHound CE).

## Attribute wildcard support (`*`)

This BOF's `--attrs` accepts `*` (which expands to `<ad:SelectionProperty>ad:all</ad:SelectionProperty>` in the SOAP request per [MS-ADDM]) alongside named attributes. That's the pattern `bofhound` requires for full graph enrichment:

```
--attrs *,ntsecuritydescriptor
```

Requests the default LDAP attribute set **plus** the constructed `nTSecurityDescriptor` attribute. Without the explicit `ntsecuritydescriptor` bofhound can build nodes but no ACL edges - no `GenericAll`/`ForceChangePassword`/`WriteDacl`.

## Collection recipe

One pass. From your beacon console:

```
adwsldapsearch --domain lab.local --query (objectClass=*) --attrs *,ntsecuritydescriptor --dn DC=lab,DC=local
```

- Omit `--ip` to auto-resolve the DC via `DsGetDcNameA`.
- Omit `--username`/`--password` to use the current access token.
- The command builder at [tools/command-builder.html](https://claude.ai/code/artifact/ca1dd0bb-b933-401d-adb2-6fc95dc623a2) generates this string interactively.

### What this pass collects

| Attribute source | Populates |
|---|---|
| Default LDAP set (`ad:all`) | `objectSid`, `objectGUID`, `sAMAccountName`, `distinguishedName`, `objectClass`, `memberOf`, `primaryGroupID`, `userAccountControl`, `servicePrincipalName`, `msDS-AllowedToDelegateTo`, `msDS-AllowedToActOnBehalfOfOtherIdentity`, and every other non-constructed attribute the DC returns by default |
| `nTSecurityDescriptor` | ACLs -> `GenericAll`, `WriteOwner`, `WriteDacl`, `ForceChangePassword`, `AddMember`, `AllExtendedRights`, `WriteSPN`, ADCS-specific edges |
| Delegation attributes above | `AllowedToDelegate`, `AllowedToAct`, `Unconstrained` (UAC bit `TRUSTED_FOR_DELEGATION`), `TrustedToAuth` edges |

### Larger environments

`(objectClass=*)` with `*,ntsecuritydescriptor` returns everything under the base DN in a single Enumerate/Pull loop - a domain with 10k objects is a few MB of NBFSE on the wire. Split by object class if you hit the beacon's output-buffer or want to isolate object types:

```
# users only
adwsldapsearch --domain lab.local --query (samAccountType=805306368) --attrs *,ntsecuritydescriptor --dn CN=Users,DC=lab,DC=local

# computers
adwsldapsearch --domain lab.local --query (objectClass=computer)   --attrs *,ntsecuritydescriptor --dn DC=lab,DC=local

# groups
adwsldapsearch --domain lab.local --query (objectClass=group)      --attrs *,ntsecuritydescriptor --dn DC=lab,DC=local

# OUs / GPOs / containers (needed for MembersOfContainer edges)
adwsldapsearch --domain lab.local --query (|(objectClass=organizationalUnit)(objectClass=groupPolicyContainer)(objectClass=container)) --attrs *,ntsecuritydescriptor --dn DC=lab,DC=local
```

Every pass appends to the same beacon log; bofhound merges them.

## Converting with bofhound

`bofhound` was written for the TrustedSec `ldapsearch` BOF. This project's output shape (`[*] Object N` header + two-space-indented `attrName : value` lines) is very close but not identical, so use the `ldapsearch` parser and let bofhound do the merge.

```bash
# from a Linux/WSL box with access to the CS log directory
pip install --upgrade bofhound

bofhound \
    --input /opt/cobaltstrike/logs \
    --output ./bh-output \
    --parser ldapsearch \
    --zip
```

Outputs one `.zip` under `./bh-output` containing the SharpHound-shaped `users.json`, `computers.json`, `groups.json`, `domains.json`, `ous.json`, `gpos.json`, `containers.json` files. That zip is what BloodHound CE ingests.

### If bofhound trips on the output format

The `ldapsearch` parser expects each object to start with `-------------------` or similar separator, and each attribute on its own line as `attrName: value`. This BOF prints `[*] Object N` as the header and `  attrName                    : value` (padded, two-space indent) as attribute lines. Two known adjustments:

1. **Object separator** - bofhound may treat consecutive `[*] Object N` lines as one big object. If your ingest looks like it merged everything, filter the beacon log to prepend `----` before each `[*] Object`:
   ```bash
   sed -i 's/^\[\*\] Object /----\n[*] Object /' beacon_*.log
   ```
2. **Attribute name padding** - bofhound splits on the first `:` after trimming whitespace. This BOF's padded column format is compatible; verify with `bofhound --debug` if a specific attribute isn't landing.

If bofhound refuses to parse, open an issue upstream (or patch its `ldapsearch` parser to accept the `[*] Object N` marker - one-line regex change).

## Loading into BloodHound CE

1. Open the BloodHound CE UI (`bh-ce` UI at `:8080` by default).
2. **Administration -> File Ingest -> Upload File(s)** and drop `bh-output/*_bloodhound.zip`.
3. Wait for **Status: Complete**. Object counts appear on the ingest dashboard.
4. Query the graph. Starter queries:
   - `MATCH p=(u:User)-[:MemberOf*1..]->(g:Group {name:"DOMAIN ADMINS@LAB.LOCAL"}) RETURN p`
   - `MATCH p=shortestPath((u:User {enabled:true})-[*1..]->(t {highvalue:true})) RETURN p`
   - `MATCH (c:Computer)-[:AllowedToDelegate]->(t) RETURN c, t`

## Coverage limits

- **Trust enumeration** - this BOF doesn't traverse forest trusts. For multi-domain forests, run the recipe against each DC (change `--ip` and `--domain`) and merge the resulting log directories in one bofhound pass.
- **Cert-services (ADCS)** - the ADCS collection needs queries against the Configuration NC and the schema NC. Add:
   ```
   adwsldapsearch --domain lab.local --query (objectClass=*) --attrs *,ntsecuritydescriptor --dn CN=Configuration,DC=lab,DC=local
   ```
- **LAPS / gMSA managed passwords** - attributes are protected; a query with `*` returns them only if the querying identity has read rights.
- **AzureAD graph edges** - not in scope; on-prem AD only.

## OPSEC note

`(objectClass=*)` with `nTSecurityDescriptor` returns a lot - several MB of NBFSE per DC. Payload is authenticated NNS-sealed inside the existing ADWS session, so it's not visible in plaintext, but the burst size and the follow-up `Pull` cadence make it obvious in flow-based sensors watching TCP/9389. If you're time-constrained on a live engagement, split by object class and stagger, or scope the base DN to `OU=Something` instead of the domain root.

## References

- MS-ADDM XPath-Level-1 Selection language (the `ad:all` SelectionProperty)
- SharpHound schema - [BloodHound CE JSON schema v5/v6](https://github.com/SpecterOps/BloodHound/blob/main/packages/go/ein/README.md)
- [bofhound](https://github.com/coffeegist/bofhound) - CS-log-to-SharpHound-JSON converter
- [SOAPHound](https://github.com/FalconForceTeam/SOAPHound) - .NET reference implementation
- [BridgeHead](https://github.com/ZakiPedio/BridgeHead) - the C++ library this BOF is based on
