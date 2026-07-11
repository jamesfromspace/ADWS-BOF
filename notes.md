

```

adwsldapsearch --ip 10.0.0.14 --domain bigsur.dev --query (&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins,CN=Users,DC=bigsur,DC=dev)) --dn DC=BIGSUR,DC=dev
[07/07 11:06:01] [+] host called home, sent: 95717 bytes
[07/07 11:06:02] received output:
[*] Object 1
  objectReferenceProperty       : e321bc8e-0b7b-4a7b-a815-d27d15ef1962
  logonCount                    : 114
  codePage                      : 0
  objectCategory                : CN=Person,CN=Schema,CN=Configuration,DC=BIGSUR,DC=dev
  description                   : Built-in account for administering the computer/domain
  uSNChanged                    : 150946
  instanceType                  : 4
  name                          : Administrator
  badPasswordTime               : 134279094642521076
  pwdLastSet                    : 134178325488210676
  msDS-SupportedEncryptionTypes : 0
  objectClass                   : top
  objectClass                   : person
  objectClass                   : organizationalPerson
  objectClass                   : user
  badPwdCount                   : 0
  sAMAccountType                : 805306368
  lastLogonTimestamp            : 134278710982231567
  uSNCreated                    : 8196
  objectGUID                    : {E321BC8E-0B7B-4A7B-A815-D27D15EF1962}
  memberOf                      : CN=Group Policy Creator Owners,CN=Users,DC=BIGSUR,DC=dev
  memberOf                      : CN=Domain Admins,CN=Users,DC=BIGSUR,DC=dev
  memberOf                      : CN=Enterprise Admins,CN=Users,DC=BIGSUR,DC=dev
  memberOf                      : CN=Schema Admins,CN=Users,DC=BIGSUR,DC=dev
  memberOf                      : CN=Administrators,CN=Builtin,DC=BIGSUR,DC=dev
  whenCreated                   : 20260331140516.0Z
  userAccountControl            : 66048
  cn                            : Administrator
  countryCode                   : 0
  primaryGroupID                : 513
  whenChanged                   : 20260707041138.0Z
  dSCorePropagationData         : 20260707142152.0Z
  dSCorePropagationData         : 20260707142152.0Z
  dSCorePropagationData         : 20260707132152.0Z
  dSCorePropagationData         : 20260707132152.0Z
  dSCorePropagationData         : 16010101000000.0Z
  lastLogon                     : 134279094711363563
  distinguishedName             : CN=Administrator,CN=Users,DC=BIGSUR,DC=dev
  adminCount                    : 1
  isCriticalSystemObject        : TRUE
  sAMAccountName                : Administrator
  objectSid                     : S-1-5-21-2526470027-2014453885-304572853-500
  lastLogoff                    : 0
  accountExpires                : 9223372036854775807
  container-hierarchy-parent    : ce17d854-1b58-43c3-94f8-a75d8d41b16a
  relativeDistinguishedName     : CN=Administrator
  distinguishedName             : CN=Administrator,CN=Users,DC=BIGSUR,DC=dev

[07/07 11:06:02] received output:
[*] Object 2
  objectReferenceProperty       : 50a8fe2e-0370-4378-9f48-e5b0f7583328
  logonCount                    : 0
  codePage                      : 0
  objectCategory                : CN=Person,CN=Schema,CN=Configuration,DC=BIGSUR,DC=dev
  description                   : IT Support Staff
  uSNChanged                    : 36899
  instanceType                  : 4
  name                          : IT Support
  badPasswordTime               : 0
  pwdLastSet                    : 134202603528223715
  objectClass                   : top
  objectClass                   : person
  objectClass                   : organizationalPerson
  objectClass                   : user
  badPwdCount                   : 0
  sAMAccountType                : 805306368
  uSNCreated                    : 29121
  objectGUID                    : {50A8FE2E-0370-4378-9F48-E5B0F7583328}
  memberOf                      : CN=Domain Admins,CN=Users,DC=BIGSUR,DC=dev
  whenCreated                   : 20260410020552.0Z
  userAccountControl            : 512
  cn                            : IT Support
  countryCode                   : 0
  primaryGroupID                : 513
  whenChanged                   : 20260410023823.0Z
  dSCorePropagationData         : 20260707142152.0Z
  dSCorePropagationData         : 20260707132152.0Z
  dSCorePropagationData         : 20260707044943.0Z
  dSCorePropagationData         : 20260707034943.0Z
  dSCorePropagationData         : 16010101000000.0Z
  lastLogon                     : 0
  distinguishedName             : CN=IT Support,OU=Users,OU=VulnLab,DC=BIGSUR,DC=dev
  adminCount                    : 1
  sAMAccountName                : it.support
  objectSid                     : S-1-5-21-2526470027-2014453885-304572853-1141
  lastLogoff                    : 0
  accountExpires                : 9223372036854775807
  userPrincipalName             : it.support@BIGSUR.dev
  container-hierarchy-parent    : e487f3fc-0afe-4f66-87af-0627259fc4ba
  relativeDistinguishedName     : CN=IT Support
  distinguishedName             : CN=IT Support,OU=Users,OU=VulnLab,DC=BIGSUR,DC=dev

[07/07 11:06:02] received output:
[*] Object 3
  objectReferenceProperty       : a07160d0-16b5-49e7-a82f-8b3ae78fdff8
  logonCount                    : 7
  codePage                      : 0
  objectCategory                : CN=Person,CN=Schema,CN=Configuration,DC=BIGSUR,DC=dev
  description                   : High value target account
  uSNChanged                    : 129235
  instanceType                  : 4
  name                          : High Value User
  badPasswordTime               : 0
  pwdLastSet                    : 134261407539190231
  objectClass                   : top
  objectClass                   : person
  objectClass                   : organizationalPerson
  objectClass                   : user
  badPwdCount                   : 0
  sAMAccountType                : 805306368
  lastLogonTimestamp            : 134261407052577462
  uSNCreated                    : 29158
  objectGUID                    : {A07160D0-16B5-49E7-A82F-8B3AE78FDFF8}
  memberOf                      : CN=Domain Admins,CN=Users,DC=BIGSUR,DC=dev
  whenCreated                   : 20260410020553.0Z
  userAccountControl            : 512
  cn                            : High Value User
  countryCode                   : 0
  primaryGroupID                : 513
  whenChanged                   : 20260617033233.0Z
  dSCorePropagationData         : 20260707142152.0Z
  dSCorePropagationData         : 20260707132152.0Z
  dSCorePropagationData         : 20260707044943.0Z
  dSCorePropagationData         : 20260707034943.0Z
  dSCorePropagationData         : 16010101000000.0Z
  lastLogon                     : 134261407660849530
  distinguishedName             : CN=High Value User,OU=Users,OU=VulnLab,DC=BIGSUR,DC=dev
  adminCount                    : 1
  sAMAccountName                : high.value
  objectSid                     : S-1-5-21-2526470027-2014453885-304572853-1147
  lastLogoff                    : 0
  accountExpires                : 9223372036854775807
  userPrincipalName             : high.value@BIGSUR.dev
  container-hierarchy-parent    : e487f3fc-0afe-4f66-87af-0627259fc4ba
  relativeDistinguishedName     : CN=High Value User
  distinguishedName             : CN=High Value User,OU=Users,OU=VulnLab,DC=BIGSUR,DC=dev

```