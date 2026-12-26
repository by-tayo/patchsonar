// The Latest page, and switching between the two pages.
// Uses make() from app.js and the past scans from history.js.

const PAGE_SIZE = 25;
const LEVELS = { Critical: "red", High: "orange", Medium: "yellow" };

const latestStatus = document.getElementById("latest-status");
const filterButtons = [...document.querySelectorAll("#filters button")];

let items = [];
let filter = "all";
let shown = PAGE_SIZE;

function showPage() {
  const latest = location.hash === "#latest";
  document.getElementById("scan-view").hidden = latest;
  document.getElementById("latest-view").hidden = !latest;
  document.getElementById("scan-link").setAttribute("aria-current", latest ? "false" : "page");
  document.getElementById("latest-link").setAttribute("aria-current", latest ? "page" : "false");
  if (latest) loadLatest();
}

async function loadLatest() {
  latestStatus.textContent = "Loading the newest CVEs.";
  try {
    const response = await fetch("/latest");
    const data = await response.json().catch(() => null);
    if (!response.ok || !data) throw new Error(data?.detail ?? "Something went wrong. Try again.");
    if (!Array.isArray(data.items)) throw new Error("The list arrived damaged. Try again.");
    items = data.items.filter(
      (item) => typeof item?.id === "string" && typeof item.summary === "string"
    );
    const updated = new Date(data.updated).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
    latestStatus.textContent = `Updated ${updated}.`;
    const notes = document.getElementById("latest-notes");
    const warnings = Array.isArray(data.warnings) ? data.warnings : [];
    notes.textContent = warnings.join(" ");
    notes.hidden = warnings.length === 0;
    document.getElementById("latest-content").hidden = false;
    findMatches();
    drawLatest();
  } catch (error) {
    // fetch() itself throws a TypeError when the site can't be reached.
    latestStatus.textContent =
      error instanceof TypeError ? "PatchSonar couldn't be reached. Try again." : error.message;
  }
}

function findMatches() {
  const names = pastPackages();
  const matcher = makeMatcher(names);
  for (const item of items) item.matches = matcher(item.summary);
  document.getElementById("forget").hidden = names.length === 0;
  document.getElementById("match-help").textContent =
    names.length === 0
      ? "Scan a file first, and this page will point out new CVEs that mention your packages."
      : `Compared with ${names.length} package names from your past scans in this browser. ` +
        "A match only means the name is mentioned, so scan your file again to be sure.";
}

const FILTERS = {
  all: ["All", () => true],
  exploited: ["Exploited", (item) => item.exploited],
  matches: ["Mentions my packages", (item) => item.matches.length > 0],
};

function drawLatest() {
  for (const button of filterButtons) {
    const [name, test] = FILTERS[button.dataset.filter];
    button.textContent = `${name} (${items.filter(test).length})`;
    button.setAttribute("aria-pressed", String(button.dataset.filter === filter));
  }
  const chosen = items.filter(FILTERS[filter][1]);
  const cards = chosen.slice(0, shown).map(makeCard);
  document.getElementById("latest-list").replaceChildren(
    ...(cards.length > 0 ? cards : [make("p", "Nothing to show here right now.")])
  );
  document.getElementById("show-more").hidden = chosen.length <= shown;
}

function makeCard(item) {
  const level = item.exploited ? "red" : LEVELS[item.severity] ?? "gray";
  const card = make("article", "", `cve ${level}`);

  const heading = make("h3");
  const link = make("a", item.id);
  link.href = `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(item.id)}`;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  heading.append(link);
  if (item.exploited) heading.append(" ", make("span", "Being exploited", "flag"));
  card.append(heading);

  if (item.matches.length > 0) {
    card.append(make("p", `Possible match: mentions ${item.matches.join(", ")}`, "match"));
  }
  const text = item.summary.length > 320 ? `${item.summary.slice(0, 320)}…` : item.summary;
  card.append(make("p", text), make("p", facts(item), "small"));
  return card;
}

function facts(item) {
  const cvss = item.cvss === null ? "No CVSS score listed" : `${item.severity}, CVSS ${item.cvss}`;
  if (item.epss === null) return `${cvss}. No exploitation estimate yet.`;
  const chance = item.epss < 0.01 ? "Under 1%" : `${Math.round(item.epss * 100)}%`;
  return `${cvss}. ${chance} chance of exploitation in 30 days.`;
}

for (const button of filterButtons) {
  button.addEventListener("click", () => {
    filter = button.dataset.filter;
    shown = PAGE_SIZE;
    drawLatest();
  });
}

document.getElementById("show-more").addEventListener("click", () => {
  shown += PAGE_SIZE;
  drawLatest();
});

document.getElementById("forget").addEventListener("click", () => {
  forgetScans();
  findMatches();
  drawLatest();
});

window.addEventListener("hashchange", showPage);
showPage();
