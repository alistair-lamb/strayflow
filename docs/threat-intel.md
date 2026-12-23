# Threat intel

[← strayflow](../README.md)

Behavior finds what nobody has reported yet. Lists add a name to what somebody has. strayflow carries a small one, gathered daily from sources that check their work: malware certificates from abuse.ch, criminal networks from Spamhaus, and indicators published by ESET, Volexity, Zscaler and Cisco Talos. [Where it comes from and what's left out](../lists/intel-sources.md).

- **It stays offline.** Every release has the list built in. **Update the built-in lists** gets a newer one when you ask, and a note appears once your copy's list is over 45 days old.
- **Dates matter.** Addresses change hands, so one only counts if the capture is from about the same time, 30 days before it was first reported to 60 days after it was last seen. Names get 90 days before and a year after. Certificates always count.
- **Shared addresses don't count.** Neither does the rest of a site when only one page on it was reported.
- **Every match says who reported it and when,** so you can check it.

For example, one of the AsyncRAT [test captures](test-results.md) scores 100 on behavior alone. Its certificate had been on abuse.ch's list for eight days when the capture was taken, which gives it a name.

**Bring your own:** drop a [ThreatFox](https://threatfox.abuse.ch/export/) export (CSV or JSON) onto the page, or any CSV with a header like this one. It stays in your browser. On the command line, use `--intel file.csv`.

```
indicator,family,first,last,source
198.51.100.7:8080,ExampleRAT,2026-12-01,2026-12-14,our own sandbox
evil[.]example,ExampleRAT,2026-12-03,,ticket 1234
```
