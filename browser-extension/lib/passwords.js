/**
 * Offline Web Crypto CSPRNG password/passphrase generator & entropy estimator.
 */

const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const DIGITS = "0123456789";
const SYMBOLS = "!@#$%^&*()-_=+[]{}:;,.?/";
const AMBIGUOUS = new Set(["0", "O", "o", "l", "1", "I"]);

const WORDLIST = [
  "acorn", "anchor", "apple", "arctic", "armor", "arrow", "aspen", "atlas",
  "autumn", "badge", "bamboo", "barrel", "basalt", "beacon", "bison", "blade",
  "boulder", "breeze", "bridge", "bronze", "brook", "cabin", "cactus", "canyon",
  "carbon", "castle", "cedar", "cipher", "cirrus", "citadel", "cobalt", "comet",
  "compass", "copper", "coral", "cosmic", "crater", "crimson", "crystal", "cypress",
  "dawn", "delta", "desert", "diamond", "dolphin", "dragon", "dynamo", "eagle",
  "echo", "eclipse", "ember", "emerald", "epoch", "equinox", "falcon", "feather",
  "fern", "fjord", "flame", "flint", "forest", "fossil", "frost", "galaxy",
  "garnet", "geyser", "glacier", "granite", "griffin", "harbor", "harvest", "hawk",
  "hazel", "helium", "horizon", "iceberg", "indigo", "iron", "island", "ivory",
  "jade", "jaguar", "jasper", "kernel", "kestrel", "keystone", "lagoon", "lantern",
  "laser", "laurel", "lava", "leopard", "lilac", "lotus", "lunar", "lynx",
  "magnet", "mango", "maple", "marble", "meadow", "mercury", "meteor", "mirage",
  "monarch", "monolith", "moon", "moss", "nebula", "neon", "nickel", "nimbus",
  "oak", "oasis", "obsidian", "ocean", "omega", "onyx", "opal", "orbit",
  "orchid", "osprey", "otter", "oxide", "ozone", "panther", "pebble", "phoenix",
  "pine", "pixel", "planet", "plasma", "platinum", "polar", "prism", "pulsar",
  "quartz", "quiver", "radar", "radium", "raven", "redwood", "reef", "ridge",
  "ripple", "river", "rocket", "ruby", "saffron", "sage", "sapphire", "saturn",
  "scarlet", "sequoia", "shadow", "shield", "sierra", "signal", "silver", "slate",
  "solar", "sonar", "sparrow", "spectrum", "sphere", "spruce", "starlight", "steel",
  "stone", "storm", "stream", "summit", "sunrise", "swift", "tempest", "terra",
  "thunder", "tiger", "timber", "titan", "topaz", "torch", "torrent", "tundra",
  "turbine", "twilight", "typhoon", "umbra", "uranium", "valley", "vapor", "vector",
  "velvet", "vertex", "vortex", "walnut", "wave", "whisper", "willow", "winter",
  "wolf", "zenith", "zephyr", "zinc", "zodiac", "zonal",
];

function secureRandomInt(maxExclusive) {
  if (maxExclusive <= 1) return 0;
  const limit = 0x100000000 - (0x100000000 % maxExclusive);
  const arr = new Uint32Array(1);
  while (true) {
    globalThis.crypto.getRandomValues(arr);
    if (arr[0] < limit) return arr[0] % maxExclusive;
  }
}

export function generatePassword({
  length = 20,
  upper = true,
  lower = true,
  digits = true,
  symbols = true,
  excludeAmbiguous = true,
} = {}) {
  if (length < 4 || length > 256) throw new Error("Length must be 4-256.");
  const buckets = [];
  for (const [enabled, chars] of [
    [upper, UPPER],
    [lower, LOWER],
    [digits, DIGITS],
    [symbols, SYMBOLS],
  ]) {
    if (!enabled) continue;
    const filtered = excludeAmbiguous
      ? Array.from(chars).filter((c) => !AMBIGUOUS.has(c)).join("")
      : chars;
    if (filtered.length > 0) buckets.push(filtered);
  }
  if (buckets.length === 0) throw new Error("Select at least one character set.");

  const combined = buckets.join("");
  const chars = [];
  if (length >= buckets.length) {
    for (const b of buckets) chars.push(b[secureRandomInt(b.length)]);
  }
  while (chars.length < length) {
    chars.push(combined[secureRandomInt(combined.length)]);
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

export function generatePassphrase({
  wordCount = 5,
  separator = "-",
  capitalize = true,
  appendNumber = true,
} = {}) {
  const words = [];
  for (let i = 0; i < wordCount; i++) {
    const w = WORDLIST[secureRandomInt(WORDLIST.length)];
    words.push(capitalize ? w[0].toUpperCase() + w.slice(1) : w);
  }
  let phrase = words.join(separator);
  if (appendNumber) phrase += String(10 + secureRandomInt(90));
  return phrase;
}

export function analyzePassword(pw) {
  if (!pw) {
    return {
      length: 0,
      poolSize: 0,
      entropyBits: 0,
      score: 0,
      rating: "Empty",
      crackTime: "Instant",
      warning: "",
    };
  }
  const hasUpper = /[A-Z]/.test(pw);
  const hasLower = /[a-z]/.test(pw);
  const hasDigits = /\d/.test(pw);
  const hasSymbols = /[^A-Za-z0-9]/.test(pw);

  let pool = 0;
  if (hasLower) pool += 26;
  if (hasUpper) pool += 26;
  if (hasDigits) pool += 10;
  if (hasSymbols) pool += 32;
  pool = Math.max(pool, 1);

  let bits = pw.length * Math.log2(pool);
  let warning = "";
  const lowered = pw.toLowerCase();
  if (["password", "123456", "qwerty", "admin", "letmein"].some((w) => lowered.includes(w))) {
    bits = Math.min(bits, 18);
    warning = "Contains a commonly leaked weak pattern.";
  } else if (/(.)\1{3,}/.test(pw)) {
    bits = Math.max(8, bits - 16);
    warning = "Repeated characters lower effective entropy.";
  }
  bits = Math.round(Math.max(0, bits) * 10) / 10;

  let rating = "Very Strong";
  if (bits < 35) rating = "Very Weak";
  else if (bits < 55) rating = "Weak";
  else if (bits < 75) rating = "Fair";
  else if (bits < 100) rating = "Strong";

  const secLog10 = (bits - 1) * Math.log10(2) - 10;
  let crackTime = "Centuries+";
  if (secLog10 < 0) crackTime = "Instant (< 1s)";
  else if (secLog10 <= 12) {
    const s = 10 ** secLog10;
    if (s < 60) crackTime = `~${Math.max(1, Math.round(s))}s`;
    else if (s < 3600) crackTime = `~${Math.round(s / 60)}m`;
    else if (s < 86400) crackTime = `~${Math.round(s / 3600)}h`;
    else if (s < 31557600) crackTime = `~${Math.round(s / 86400)}d`;
    else crackTime = `~${Math.round(s / 31557600)} yrs`;
  }

  return {
    length: pw.length,
    poolSize: pool,
    entropyBits: bits,
    score: Math.min(100, Math.round((bits / 110) * 100)),
    rating,
    crackTime,
    warning,
  };
}
