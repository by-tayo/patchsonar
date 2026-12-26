// Steps 7 and 8: send the file, then draw the radar, fix list and risk map.
//
// Package names and descriptions come from outside this site, so they are
// always added with textContent, never innerHTML. That way the browser shows
// them as plain text and can't run them as code.

const MAX_BYTES = 2 * 1024 * 1024;

const form = document.getElementById("scan-form");
const fileInput = document.getElementById("file");
const button = document.getElementById("scan-button");
const statusLine = document.getElementById("status");
const results = document.getElementById("results");
const notes = document.getElementById("notes");
const radar = document.getElementById("radar");
const riskMap = document.getElementById("risk-map");
const details = document.getElementById("package-details");
const moreFindings = document.getElementById("more-findings");
const FINDINGS_AT_ONCE = 20;
let waitingFindings = []; // the ones that "Show more" adds

// Make an element with optional text and class: make("p", "Hello", "small")
function make(tag, text = "", className = "") {
  const element = document.createElement(tag);
  element.textContent = text;
  if (className) element.className = className;
  return element;
}

// SVG shapes need their own version of createElement.
function makeShape(tag, attributes, className) {
  const shape = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attributes)) shape.setAttribute(name, value);
  shape.setAttribute("class", className);
  return shape;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault(); // stay on this page instead of reloading it
  const file = fileInput.files[0];
  if (!file) return;

  results.hidden = true;
  if (file.size > MAX_BYTES) {
    statusLine.textContent = "This file is over the 2 MB limit.";
    return;
  }

  button.disabled = true;
  radar.classList.add("scanning"); // the CSS makes the sweep turn faster
  drawBlips([]);
  setCaption("Scanning.");
  statusLine.textContent = "Scanning. Large files can take up to a minute.";
  try {
    const result = await scan(await file.text());
    showResults(result);
    rememberScan(result.packages);
    statusLine.textContent = "";
  } catch (error) {
    statusLine.textContent = error.message;
    setCaption("Waiting for a file.");
  } finally {
    button.disabled = false;
    radar.classList.remove("scanning");
  }
});

async function scan(text) {
  let response;
  try {
    response = await fetch("/scan", {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: text,
    });
  } catch {
    throw new Error("PatchSonar couldn't be reached. Check your connection and try again.");
  }

  const data = await response.json().catch(() => null);
  if (!response.ok || !data) {
    throw new Error(data?.detail ?? "Something went wrong. Try again.");
  }
  return data;
}

function showResults(result) {
  const score = document.getElementById("score");
  score.textContent = result.score;
  score.className = result.level;

  document.getElementById("headline").textContent = headline(result);
  document.getElementById("counts").textContent =
    `${result.affected_count} of ${result.packages.length} packages in your ` +
    `${result.file_type} have known vulnerabilities.`;

  // The server sorts packages from worst to least, so the order is kept here.
  const affected = result.packages.filter((item) => item.vulnerabilities.length > 0);
  const clean = result.packages.filter((item) => item.vulnerabilities.length === 0);

  showRadar(result.packages, affected.length);
  showNotes(result);
  showFixList(result.fix_first);
  showRiskMap(affected);
  showFindings(result.findings);
  showClean(clean);
  results.hidden = false;
  document.getElementById("headline").focus();
}

function setCaption(text) {
  document.getElementById("radar-caption").textContent = text;
}

function showRadar(packages, affectedCount) {
  drawBlips(packages);
  setCaption(
    affectedCount > 0
      ? "Closer to the center means higher risk. Numbers match the fix list."
      : "No known vulnerabilities on the radar."
  );
}

function drawBlips(packages) {
  const shapes = [];
  packages.slice(0, 150).forEach((item, index) => {
    // Turning 137.5 degrees each time spreads the dots out evenly.
    const angle = (index * 137.5 * Math.PI) / 180;
    const affected = item.vulnerabilities.length > 0;
    // Score 100 sits near the center, and clean packages sit on the edge.
    const distance = affected ? 86 - item.score * 0.64 : 92;
    const x = Math.cos(angle) * distance;
    const y = Math.sin(angle) * distance;

    if (!affected) {
      shapes.push(makeShape("circle", { cx: x, cy: y, r: 1.2 }, "blip-clean"));
      return;
    }
    const inFixList = index < 5;
    if (inFixList) {
      const number = makeShape("text", { x, y }, "blip-number");
      number.textContent = index + 1;
      shapes.push(number);
    }
    shapes.push(makeShape("circle", { cx: x, cy: y, r: inFixList ? 7 : 3 }, `blip ${item.level}`));
  });
  // Later shapes cover earlier ones. Reversing puts the worst package on top,
  // with its number above its dot.
  document.getElementById("blips").replaceChildren(...shapes.reverse());
}

function headline(result) {
  if (result.level === "red") return "Yes. Fix the first item now.";
  if (result.level === "orange") return "Yes. Plan these fixes soon.";
  if (result.level === "yellow") return "Yes, but the risk looks low.";
  // Never say "safe": a scanner only knows about problems that were reported.
  return "No known vulnerabilities found.";
}

function showNotes(result) {
  const messages = [];
  if (!result.complete) {
    messages.push(`Scan incomplete. ${result.warnings.join(" ")}`);
  }
  if (result.packages.some((item) => item.estimated)) {
    messages.push(
      "Versions marked “estimated” come from a range, so the lowest allowed version was checked. " +
      "For exact results, upload package-lock.json or a requirements.txt with == versions."
    );
  }
  if (result.skipped.length > 0) {
    const names = result.skipped.slice(0, 10);
    const others = result.skipped_count - names.length;
    const shown = names.join(", ");
    const more = others > 0 ? ` and ${others} more` : "";
    messages.push(`Not checked, because they have no usable version or aren't npm or PyPI packages: ${shown}${more}.`);
  }

  notes.replaceChildren(...messages.map((message) => make("p", message)));
  notes.hidden = messages.length === 0;
}

function showFixList(fixes) {
  document.getElementById("fix-section").hidden = fixes.length === 0;
  document.getElementById("fix-list").replaceChildren(...fixes.map((fix) => make("li", fix)));
}

function label(item) {
  return `${item.name} ${item.version}${item.estimated ? " (estimated)" : ""}`;
}

function showRiskMap(affected) {
  details.hidden = true;
  document.getElementById("map-section").hidden = affected.length === 0;

  const tiles = affected.map((item) => {
    const tile = make("button", "", `tile ${item.level}`);
    tile.type = "button";
    tile.setAttribute("aria-pressed", "false");

    // A text bar such as ██████░░░░ for a score of 60.
    const filled = Math.max(1, Math.round(item.score / 10));
    const bar = make("span", "█".repeat(filled) + "░".repeat(10 - filled), "bar");
    bar.setAttribute("aria-hidden", "true"); // the score already says this

    tile.append(make("span", label(item)), make("b", item.score), bar);
    tile.addEventListener("click", () => {
      for (const other of tiles) other.setAttribute("aria-pressed", String(other === tile));
      showDetails(item);
    });
    return tile;
  });
  riskMap.replaceChildren(...tiles);
}

function showFindings(findings) {
  document.getElementById("findings-section").hidden = findings.length === 0;
  document.getElementById("findings-title").textContent =
    `${findings.length} ${findings.length === 1 ? "vulnerability" : "vulnerabilities"}`;
  document.getElementById("findings-list").replaceChildren();
  waitingFindings = findings;
  addFindings();
}

function addFindings() {
  const next = waitingFindings.slice(0, FINDINGS_AT_ONCE);
  waitingFindings = waitingFindings.slice(FINDINGS_AT_ONCE);
  document.getElementById("findings-list").append(...next.map(makeFinding));
  moreFindings.hidden = waitingFindings.length === 0;
}

moreFindings.addEventListener("click", addFindings);

function makeFinding(finding) {
  const block = makeVulnerability(finding);
  if (finding.aliases.length > 0) {
    block.append(make("p", `Also known as ${finding.aliases.join(", ")}`, "small"));
  }
  const places = make("ul", "", "places");
  for (const item of finding.packages) {
    const fix = item.fixed_in ? `fixed in ${item.fixed_in}` : "no fix listed yet";
    places.append(make("li", `${label(item)}: ${fix}`));
  }
  block.append(places);
  return block;
}

function showClean(clean) {
  const section = document.getElementById("clean-section");
  section.hidden = clean.length === 0;
  section.open = false;
  document.getElementById("clean-title").textContent =
    `${clean.length} ${clean.length === 1 ? "package" : "packages"} with no known vulnerabilities`;
  document.getElementById("clean-list").replaceChildren(
    ...clean.map((item) => make("li", label(item)))
  );
}

function showDetails(item) {
  details.replaceChildren(make("h2", `${item.name} ${item.version}`));
  details.append(make("p", item.fix));

  for (const vulnerability of item.vulnerabilities) {
    const block = makeVulnerability(vulnerability);
    const fix = vulnerability.fixed_in ? `Fixed in ${vulnerability.fixed_in}.` : "No fix listed yet.";
    block.append(make("p", fix, "small"));
    details.append(block);
  }

  details.hidden = false;
  details.focus();
  details.scrollIntoView({ block: "nearest" });
}

// The heading, description and reason, which findings and package details share.
function makeVulnerability(vulnerability) {
  const block = make("article", "", `vulnerability ${vulnerability.level}`);
  const heading = make("h3");
  // Only ever link to OSV, whatever the server sends.
  const trusted = String(vulnerability.url).startsWith("https://osv.dev/vulnerability/");
  const link = make(trusted ? "a" : "span", vulnerability.id);
  if (trusted) {
    link.href = vulnerability.url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
  }
  heading.append(link, " ", make("strong", vulnerability.score));
  block.append(
    heading,
    make("p", vulnerability.summary),
    make("p", `${vulnerability.reason}.`, "small")
  );
  return block;
}
