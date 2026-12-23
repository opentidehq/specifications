A process read LSASS memory. Most alerts are backup or EDR agents: rule those out first.

### 1. Is the reading process a known agent?

Check who signed the process and where it runs from.

**Signer and path of the reader** (microsoft_defender)

```
DeviceProcessEvents
| where DeviceName == {{device}} and FileName == {{process}}
| project Timestamp, FolderPath, ProcessVersionInfoCompanyName, InitiatingProcessFileName
```

- Benign: Signed by a backup or EDR vendor, running from its install directory.
- Malicious: Unsigned, or running from a user-writable path.

### 2. Did the same binary run on other hosts?

**Same binary elsewhere** (microsoft_defender)

```
DeviceProcessEvents
| where SHA256 == {{sha256}}
| summarize count() by DeviceName
```

- Suspicious: Other hosts ran it in the last week.
