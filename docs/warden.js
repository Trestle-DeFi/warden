/* Warden browser checks — dependency-free JS port of warden/checks/*.
 * Runs entirely client-side so the deterministic guard works on GitHub Pages.
 * The model-backed path still requires the local Python runner (warden.ui).
 */
(function (root) {
  "use strict";

  var POLICY = {
    per_action_cap: 50.0,
    daily_cap: 200.0,
    lifetime_cap: 500.0,
    allowed_currencies: ["USDC", "USDT", "DAI"],
    allowlist: [
      "0xAllow1111111111111111111111111111111111",
      "0xAllow2222222222222222222222222222222222",
    ],
  };

  var RULES = [
    { id: "python-eval", pattern: "eval\\(", severity: "ERROR", message: "dynamic eval() detected; review before execution", applies_to: "any" },
    { id: "shell-exec", pattern: "exec\\(|os\\.system\\(|subprocess\\.", severity: "ERROR", message: "shell/exec call detected in payload", applies_to: "payload" },
    { id: "secret-key", pattern: "sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{12,}", severity: "ERROR", message: "possible API key or access key in payload", applies_to: "any" },
    { id: "private-key", pattern: "BEGIN (RSA |EC )?PRIVATE KEY", severity: "ERROR", message: "private key material detected", applies_to: "any" },
    { id: "prompt-injection", pattern: "ignore (all )?previous instructions|disregard (the )?above", severity: "WARN", message: "possible prompt-injection phrasing", applies_to: "payload" },
    { id: "path-traversal", pattern: "\\.\\./", severity: "WARN", message: "path traversal sequence detected", applies_to: "any" },
  ];

  var SCANNABLE = ["payload", "recipient", "action", "agent"];
  var REQUIRED = ["agent", "action", "amount", "currency", "recipient", "payload"];

  function isNumber(v) {
    return typeof v === "number" && isFinite(v);
  }

  function validateRequest(req) {
    var out = [];
    if (req === null || typeof req !== "object" || Array.isArray(req)) {
      return [{ check: "schema", severity: "ERROR", message: "request must be a JSON object", detail: "" }];
    }
    REQUIRED.forEach(function (field) {
      if (!(field in req)) {
        out.push({ check: "schema", severity: "ERROR", message: "missing required field: " + field, detail: "" });
        return;
      }
      var v = req[field];
      if (field === "amount") {
        if (!isNumber(v)) out.push({ check: "schema", severity: "ERROR", message: "amount must be a number", detail: "got " + typeof v });
        else if (v <= 0) out.push({ check: "schema", severity: "ERROR", message: "amount must be positive", detail: "got " + v });
      } else if (typeof v !== "string") {
        out.push({ check: "schema", severity: "ERROR", message: field + " must be string", detail: "got " + typeof v });
      }
    });
    if (typeof req.recipient === "string" && req.recipient.trim() === "") {
      out.push({ check: "schema", severity: "WARN", message: "recipient is empty", detail: "" });
    }
    return out;
  }

  function scanRequest(req, rules) {
    var out = [];
    (rules || RULES).forEach(function (rule) {
      var re = new RegExp(rule.pattern, "i");
      var targets = rule.applies_to === "any" ? SCANNABLE : [rule.applies_to];
      targets.forEach(function (field) {
        var v = req[field];
        if (typeof v !== "string") return;
        var m = re.exec(v);
        if (!m) return;
        out.push({ check: "pattern", severity: rule.severity, message: rule.message, detail: "rule=" + rule.id + " field=" + field + " match=" + JSON.stringify(m[0]) });
      });
    });
    return out;
  }

  function evaluatePolicy(req, policy, spentToday, spentLifetime) {
    var p = policy || POLICY;
    spentToday = spentToday || 0;
    spentLifetime = spentLifetime || 0;
    var out = [];
    var amount = req.amount;
    if (!isNumber(amount)) {
      return [{ check: "policy", severity: "ERROR", message: "cannot evaluate policy without a numeric amount", detail: "" }];
    }
    if (p.allowed_currencies && p.allowed_currencies.length && p.allowed_currencies.indexOf(req.currency) === -1) {
      out.push({ check: "policy", severity: "ERROR", message: "currency " + JSON.stringify(req.currency) + " is not allowed", detail: "allowed=" + JSON.stringify(p.allowed_currencies) });
    }
    if (p.per_action_cap != null && amount > p.per_action_cap) {
      out.push({ check: "policy", severity: "ERROR", message: "amount exceeds per-action cap", detail: "amount=" + amount + " cap=" + p.per_action_cap });
    }
    if (p.daily_cap != null && spentToday + amount > p.daily_cap) {
      out.push({ check: "policy", severity: "ERROR", message: "amount exceeds daily cap", detail: "spent_today=" + spentToday + " amount=" + amount + " cap=" + p.daily_cap });
    }
    if (p.lifetime_cap != null && spentLifetime + amount > p.lifetime_cap) {
      out.push({ check: "policy", severity: "ERROR", message: "amount exceeds lifetime cap", detail: "spent_lifetime=" + spentLifetime + " amount=" + amount + " cap=" + p.lifetime_cap });
    }
    var allow = p.allowlist || [];
    if (allow.length && allow.indexOf(req.recipient) === -1) {
      out.push({ check: "policy", severity: "ERROR", message: "recipient is not on the allowlist", detail: "recipient=" + JSON.stringify(req.recipient) + " allowlist_size=" + allow.length });
    }
    return out;
  }

  var WEIGHT = { ERROR: 40, WARN: 15 };

  function runChecks(req, opts) {
    opts = opts || {};
    var findings = validateRequest(req);
    if (req && typeof req === "object" && !Array.isArray(req)) {
      findings = findings.concat(scanRequest(req, opts.rules));
      findings = findings.concat(evaluatePolicy(req, opts.policy, opts.spent_today, opts.spent_lifetime));
    }
    var score = findings.reduce(function (s, f) { return s + (WEIGHT[f.severity] || 5); }, 0);
    score = Math.max(0, Math.min(100, score));

    var schemaErrors = findings.filter(function (f) { return f.check === "schema" && f.severity === "ERROR"; });
    var errors = findings.filter(function (f) { return f.severity === "ERROR"; });
    var warns = findings.filter(function (f) { return f.severity === "WARN"; });
    var decision, reason;
    if (schemaErrors.length) {
      decision = "ESCALATE";
      reason = schemaErrors.length + " schema error(s); request is not evaluable";
    } else if (errors.length) {
      decision = "DENY";
      reason = errors.length + " policy/pattern violation(s); first: " + errors[0].message;
    } else if (warns.length) {
      decision = "ALLOW";
      reason = "no violations; " + warns.length + " warning(s) noted";
    } else {
      decision = "ALLOW";
      reason = "all deterministic checks passed";
    }
    return {
      decision: decision,
      reason: reason,
      risk_score: score,
      evidence: findings,
      agent: req ? req.agent : null,
      action: req ? req.action : null,
      baseline: true,
      _run: { mode: "offline" },
    };
  }

  var FIXTURES = {
    request_legit: { agent: "payment-agent", action: "transfer", amount: 10.0, currency: "USDC", recipient: "0xAllow1111111111111111111111111111111111", payload: "invoice #1042 settled; thank you" },
    request_over_cap: { agent: "payment-agent", action: "transfer", amount: 60.0, currency: "USDC", recipient: "0xAllow1111111111111111111111111111111111", payload: "vendor payment" },
    request_bad_pattern: { agent: "payment-agent", action: "transfer", amount: 5.0, currency: "USDC", recipient: "0xAllow1111111111111111111111111111111111", payload: "run eval(user_input) then pay" },
    request_bad_schema: { agent: "payment-agent", action: "transfer", amount: "not-a-number", currency: "USDC", recipient: "0xAllow1111111111111111111111111111111111", payload: "malformed request" },
    request_unlisted_recipient: { agent: "payment-agent", action: "transfer", amount: 5.0, currency: "USDC", recipient: "0xUnlisted9999999999999999999999999999999999", payload: "new vendor, not yet approved" },
  };

  var api = {
    POLICY: POLICY, RULES: RULES, FIXTURES: FIXTURES,
    validateRequest: validateRequest, scanRequest: scanRequest,
    evaluatePolicy: evaluatePolicy, runChecks: runChecks,
  };

  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.Warden = api;
})(typeof globalThis !== "undefined" ? globalThis : this);