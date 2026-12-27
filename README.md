# PatchSonar
 
Upload a project's package list and see which known vulnerabilities affect it, how risky they are, and what to fix first. The Latest page shows the newest CVEs and points out any that mention packages you have scanned.
 
This is a personal learning project. Don't rely on it as your only security check.
 
## Demo
 


[Watch the demo video](https://youtu.be/riqfuHyzQ-g)


 
## How it works
 
| Step | File | What it does |
| --- | --- | --- |
| 1 | `parsers.py` | Reads `requirements.txt`, `package-lock.json`, `package.json`, or a CycloneDX or SPDX SBOM in JSON |
| 2 | `lookup.py` | Finds known vulnerabilities on [OSV.dev](https://osv.dev) |
| 3 | `enrich.py` | Adds [CISA KEV](https://github.com/cisagov/kev-data) and [EPSS](https://www.first.org/epss/) data |
| 4 | `scoring.py`, `scanner.py` | Scores each package and writes the fixes |
| 5 | `main.py` | Runs the web server |
| | `latest.py` | Collects the last 24 hours of CVEs from [NVD](https://nvd.nist.gov) and the last 7 days of KEV |
| 6 and 7 | `static/` | Shows the fix list, risk map and Latest page |
 
## Run it
 
PatchSonar runs on your own computer. It isn't hosted anywhere. You need Python 3.11 or later and an internet connection, because the vulnerability data is looked up live.
 
```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
 
pytest                                             # run the tests
python scanner.py samples/old-requirements.txt     # scan in the terminal
uvicorn main:app --reload                          # open http://localhost:8000
```
 
Only your computer can open that address. Press Ctrl+C in the terminal to stop it.
 
The files in `samples` list old, vulnerable versions, so you can see what a finding looks like. I also tested dependencies from my other projects to check whether PatchSonar flags their vulnerabilities. One of my own lockfiles had a single vulnerable package, `css-what`, and PatchSonar told me which version to upgrade to. A `package.json` with 12 packages came back clean. Scan these files, but don't install them.


## Automated checks
 
GitHub Actions runs these on every pull request, every push to `main` and every Monday.
 
| Check | What it looks for |
| --- | --- |
| `pytest` | Broken features |
| `pip-audit` | Known vulnerabilities in the Python libraries |
| `bandit` | Risky Python code |
| `trivy` | Leaked secrets and vulnerable packages |
 
## Update the libraries
 
`requirements.txt` lists the libraries this project uses. `requirements.lock` adds the ones they need, with checksums, and is what the automated checks install. After changing the first, rebuild the second with [uv](https://docs.astral.sh/uv/):
 
```bash
uv pip compile requirements.txt --universal --python-version 3.11 --generate-hashes -o requirements.lock
```
 
## Scoring
 
Severity gives the base points: Critical 60, High 40, Moderate 20, Low 10, Unknown 25. The EPSS chance adds up to 40 more. Anything on the KEV list, or reported as malicious, scores 100. The project's score is its worst package. These weights are this project's own choice, not an industry standard.
 
## Security rules for changes
 
- Text from files and other sites is added to the page with `textContent`, never `innerHTML`.
- The Content Security Policy in `main.py` stays strict. Don't add `unsafe-inline`.
- The browser can open everything in `static/`, so don't put anything private there.
 
## Limits
 
- It checks versions only. It doesn't know whether your code uses the vulnerable part of a package.
- It finds only vulnerabilities that have been reported. "No known vulnerabilities" doesn't mean "safe".
- A version range is checked at its lowest allowed version and marked "estimated". For `>1.0`, that is 1.0 itself, which may report too much.
- Conditions such as `; python_version < "3.8"` are ignored, so those packages are always checked.
- "No fix listed" can also mean that the record lists affected versions but not the fixed one.
- A file can be up to 2 MB and 1,000 packages. A scan covers up to 5,000 vulnerabilities, and 1,000 for one package. Reaching either limit shows a warning.
- You can scan 10 files a minute. The count is kept in memory, so it starts again when PatchSonar restarts.
- An SBOM must be JSON, and only its npm and PyPI packages are checked.
- The Latest page refreshes every 30 minutes. Brand-new CVEs often have no score yet, and they are sorted lower.
- "Mentions my packages" only looks for the name in the description. It can be wrong in both directions, so scan the file again to be sure.
- The names of scanned packages are kept in your browser for the Latest page. "Forget my past scans" deletes them.
- Uploads are read in memory and not saved. Package names and versions are sent to OSV.dev, and CVE numbers to FIRST (EPSS).
 
## Data and credits
 
- [OSV.dev](https://osv.dev) supplies the vulnerability records. Those for npm and Python come mainly from the [GitHub Advisory Database](https://github.com/advisories) and the [PyPI Advisory Database](https://github.com/pypa/advisory-database), both [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), and from [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) (Apache 2.0). PatchSonar merges duplicates and adds its own scores.
- This product uses the NVD API but is not endorsed or certified by the NVD.
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) data is CC0. CISA doesn't endorse this project.
- [EPSS](https://www.first.org/epss/) scores come from FIRST.
 
## License
 
[MIT](LICENSE)
 
