// Remembers which packages were scanned, so the Latest page can look for them.
// The list stays in this browser (localStorage) and is never sent anywhere.

const HISTORY_KEY = "patchsonar-packages";
const MAX_REMEMBERED = 2000;
const MAX_NAME_LENGTH = 214;
const MAX_CHARACTERS = 250_000;

function pastPackages() {
  try {
    return cleanNames(JSON.parse(localStorage.getItem(HISTORY_KEY)));
  } catch {
    return []; // storage is blocked or damaged
  }
}

function rememberScan(packages) {
  const names = cleanNames([...packages.map((item) => item.name), ...pastPackages()]);
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(names));
  } catch {
    // Scanning still works without a history.
  }
}

// Remove repeats and impossible names, and stop when the list is long enough.
function cleanNames(names) {
  if (!Array.isArray(names)) return [];
  const clean = [];
  let characters = 0;
  for (const name of new Set(names)) {
    if (typeof name !== "string" || name.length === 0 || name.length > MAX_NAME_LENGTH) continue;
    characters += name.length;
    if (clean.length === MAX_REMEMBERED || characters > MAX_CHARACTERS) break;
    clean.push(name);
  }
  return clean;
}

function forgetScans() {
  try {
    localStorage.removeItem(HISTORY_KEY);
  } catch {
    // There was nothing to forget.
  }
}

// These package names are also everyday words, so "sends requests" is not a match.
const EVERYDAY_WORDS = new Set([
  "async", "attrs", "black", "bytes", "chalk", "click", "colors", "commander", "cookie",
  "cors", "debug", "events", "express", "flask", "form-data", "glob", "got", "ini", "jest",
  "marked", "moment", "ms", "next", "node", "open", "packaging", "path", "process", "react",
  "redis", "request", "requests", "rich", "send", "server", "sharp", "url", "util", "uuid", "ws",
]);

// Build a function that returns the past packages a description mentions.
function makeMatcher(names) {
  const patterns = names.map((name) => {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    // Don't match inside a longer name: "vue" is not in "vue-router".
    // This avoids (?<!...), which Safari before 16.4 can't read.
    const start = `(?:^|[^\\w@/.-])${escaped}`;
    // "next" may be written as "Next.js".
    let end = "(?:\\.js)?(?![\\w/-]|\\.\\w)";
    if (name.length === 1 || EVERYDAY_WORDS.has(name)) {
      // Ask for a clue that this is the package: "requests before 2.33.0".
      end = "(?:\\.js\\b| (?:v?\\d|before|prior to|through|versions|package|library|npm|is an? ))";
    }
    return { name, lower: name.toLowerCase(), pattern: new RegExp(start + end, "i") };
  });

  return (text) => {
    const lowerText = text.toLowerCase();
    return patterns
      // includes() is quick and rules out nearly every name before the slower pattern.
      .filter(({ lower, pattern }) => lowerText.includes(lower) && pattern.test(text))
      .map(({ name }) => name);
  };
}
