### 1. Where did the account sign in from today?

**Sign-ins by country (Splunk)** (splunk)

```
index=azure sourcetype=azure:signin user={{account}}
| stats count by src_ip, Country
```

**Sign-ins by country (Elastic)** (elastic, esql)

```
FROM logs-azure.signinlogs-*
| WHERE user.name == {{ account }}
| STATS count = COUNT(*) BY source.geo.country_iso_code
```

**Sign-ins of the account (Exabeam)** (exabeam)

```
activity_type:"app-login" AND user:{{account}}
```

- Benign: One of the addresses belongs to the corporate VPN.
- Suspicious: Neither address was seen for this account before.

### 2. Which rules of the tenant changed the account's risk?

Look for other alerts on the account in the same day.

**All alerts of the day** (sentinel)

```
SecurityAlert
| summarize count() by AlertName, AlertSeverity
```

### 3. Does the account's owner confirm the travel?

Ask through a channel the account does not control.

- Benign: The owner confirms both sign-ins.
- Malicious: The owner does not know one of them.
