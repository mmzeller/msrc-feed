# msrc-feed

A copy of Microsoft's Security Update Guide data, refreshed every 3 hours by a GitHub Action.

Microsoft's API (api.msrc.microsoft.com) doesn't let web pages on other sites read it, so a browser dashboard can't load it directly. This repo's Action fetches it on GitHub's servers and saves `msrc.json`, which any page can read from:

```
https://raw.githubusercontent.com/mmzeller/msrc-feed/main/msrc.json
```

`msrc.json` holds every Microsoft CVE released in the last 60 days, with the following fields: CVE, title, release date, Microsoft severity, exploited status, CVSS score, out-of-band flag, a no-customer-action flag (cloud fixes Microsoft already applied), affected product names, tags, and the fixes (KB number and/or fixed build, with the products each one applies to). Azure Linux package entries are left out.

The file is only rewritten when Microsoft's data actually changes, so commits happen a few times a month (always on Patch Tuesday).

To refresh by hand: **Actions → Refresh Microsoft feed → Run workflow**.

Data comes from Microsoft's public [Security Update Guide API](https://api.msrc.microsoft.com/cvrf/v3.0/updates). Not affiliated with Microsoft.
