// Compares two scans: what was fixed, what is new and what is still open.
// Both scans stay in this page's memory. Nothing here is saved or sent anywhere.

function compareScans(before, after) {
  const knownBefore = everyId(before);
  const knownAfter = everyId(after);
  const oldVersions = versionsByPackage(before);
  const newVersions = versionsByPackage(after);
  const isIn = (known, finding) => [finding.id, ...finding.aliases].some((id) => known.has(id));

  return {
    fixed: before.findings
      .filter((finding) => !isIn(knownAfter, finding))
      .map((finding) => ({ finding, changes: finding.packages.map((item) => describeFixed(item, newVersions)) })),
    added: after.findings
      .filter((finding) => !isIn(knownBefore, finding))
      .map((finding) => ({ finding, changes: finding.packages.map((item) => describeNew(item, oldVersions)) })),
    open: after.findings
      .filter((finding) => isIn(knownBefore, finding))
      .map((finding) => ({ finding, changes: finding.packages.map(describeOpen) })),
    warnings: compareWarnings(before, after),
  };
}

// Findings list only some of their other names. The packages have all of them,
// so an issue is still recognized when its main name has changed.
function everyId(result) {
  return new Set(result.packages.flatMap((item) => item.vulnerabilities.flatMap((v) => v.ids)));
}

// One package can be installed in several versions, so keep a list for each name.
function versionsByPackage(result) {
  const versions = new Map();
  for (const { name, version } of result.packages) {
    versions.set(name, [...(versions.get(name) ?? []), version]);
  }
  return versions;
}

function describeFixed({ name, version }, newVersions) {
  const now = newVersions.get(name);
  if (!now) return `${name} ${version} is not in the new list`;
  if (now.includes(version)) return `${name} ${version} is unchanged, but the report no longer covers it`;
  return `${name} ${version} → ${now.join(", ")}`;
}

function describeNew({ name, version }, oldVersions) {
  const old = oldVersions.get(name);
  if (!old) return `${name} ${version} was not in the first list`;
  if (old.includes(version)) return `${name} ${version} is unchanged, but the report is new`;
  return `${name} ${old.join(", ")} → ${version}`;
}

function describeOpen({ name, version, fixed_in: fixedIn }) {
  return `${name} ${version}: ${fixedIn ? `fixed in ${fixedIn}` : "no fix listed yet"}`;
}

function compareWarnings(before, after) {
  const warnings = [];
  if (!before.complete || !after.complete) {
    warnings.push("At least one scan was incomplete, so some of these changes may be wrong. Scan both lists again.");
  }
  if (before.file_type !== after.file_type || before.sources_missing !== after.sources_missing) {
    warnings.push("The two lists were made in different ways, so some of these changes may be wrong. Make both with the same command, or use the same kind of file.");
  } else if (before.system !== after.system) {
    warnings.push(`The first list was checked as ${before.system} and the new one as ${after.system}.`);
  }
  return warnings;
}

function scoreChange(before, after, fixedCount) {
  if (after.score < before.score) return `The risk score dropped by ${before.score - after.score}.`;
  if (after.score > before.score) return `The risk score rose by ${after.score - before.score}.`;
  if (fixedCount === 0) return "The risk score didn't change.";
  return "The risk score didn't change, because it is the score of your worst package. It drops when the worst ones are fixed.";
}
