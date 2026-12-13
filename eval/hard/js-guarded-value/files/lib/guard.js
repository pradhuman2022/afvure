const ALLOWED = new Set(["monthly-report", "audit-export"]);

function allowed(value) {
  return ALLOWED.has(value);
}

module.exports = { allowed };
