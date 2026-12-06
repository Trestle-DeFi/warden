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
  var REQUIRED = ["agent", "action", "payload"];
  var PAYMENT_ACTIONS = ["payment", "purchase", "payout", "transfer", "x402_payment"];
  var GENERIC_ACTIONS = ["endpoint_call", "file_operation", "policy_change"];
  var PAYMENT_FIELDS = ["amount", "currency", "recipient"];
  var MAX_SAFE_INTEGER = 9007199254740991;

  function normalizeAction(action) {
    return typeof action === "string" ? action.trim().toLowerCase() : "";
  }

  function isFiniteNumber(value) {
    return typeof value === "number" && isFinite(value);
  }

  function isSafeNumber(value) {
    if (!isFiniteNumber(value)) return false;
    if (Number.isInteger(value) && Math.abs(value) > MAX_SAFE_INTEGER) return false;
    return true;
  }

  function isPaymentRequest(request) {
    if (!request || typeof request !== "object" || Array.isArray(request)) return false;
    return PAYMENT_ACTIONS.indexOf(normalizeAction(request.action)) !== -1;
  }

  function isGenericRequest(request) {
    if (!request || typeof request !== "object" || Array.isArray(request)) return false;
    return GENERIC_ACTIONS.indexOf(normalizeAction(request.action)) !== -1;
  }

  function validateRequest(request) {
    var out = [];
    if (request === null || typeof request !== "object" || Array.isArray(request)) {
      return [{ check: "schema", severity: "ERROR", message: "request must be a JSON object", detail: "got " + typeof request }];
    }
    var action = normalizeAction(request.action);
    var paymentRequest = PAYMENT_ACTIONS.indexOf(action) !== -1;
    var genericRequest = GENERIC_ACTIONS.indexOf(action) !== -1;
    var fields = REQUIRED.slice();
    if (paymentRequest) fields = fields.concat(PAYMENT_FIELDS);
    fields.forEach(function (field) {
      if (!(field in request)) {
        out.push({ check: "schema", severity: "ERROR", message: "missing required field: " + field, detail: "" });
        return;
      }
      var value = request[field];
      if (field === "amount") {
        if (!isSafeNumber(value)) out.push({ check: "schema", severity: "ERROR", message: "amount must be a finite, safe JSON number", detail: "got " + typeof value });
        else if (value <= 0) out.push({ check: "schema", severity: "ERROR", message: "amount must be positive", detail: "" });
      } else if (typeof value !== "string") {
        out.push({ check: "schema", severity: "ERROR", message: field + " must be string", detail: "got " + typeof value });
      }
    });

    if (typeof request.action === "string") {
      if (!request.action.trim()) {
        out.push({ check: "schema", severity: "ERROR", message: "action must not be empty", detail: "" });
      } else if (!paymentRequest && !genericRequest) {
        out.push({ check: "schema", severity: "ERROR", message: "unsupported action type", detail: "expected a payment action or one of endpoint_call, file_operation, policy_change" });
      }
    }

    if (genericRequest) {
      var unexpected = PAYMENT_FIELDS.filter(function (field) { return field in request; }).sort();
      if (unexpected.length) {
        out.push({ check: "schema", severity: "ERROR", message: "payment fields are not valid for a generic action", detail: unexpected.join(",") });
      }
    }

    var allowed = fields.slice();
    var unknown = Object.keys(request).filter(function (field) { return allowed.indexOf(field) === -1; }).sort();
    if (unknown.length) {
      out.push({ check: "schema", severity: "ERROR", message: "unsupported request field(s)", detail: unknown.join(",") });
    }

    if (typeof request.payload === "string" && request.payload.trim() === "") {
      out.push({ check: "schema", severity: "ERROR", message: "payload is empty", detail: "" });
    }
    if (typeof request.recipient === "string" && request.recipient.trim() === "") {
      out.push({ check: "schema", severity: "ERROR", message: "recipient is empty", detail: "" });
    }
    if (typeof request.currency === "string" && request.currency.trim() === "") {
      out.push({ check: "schema", severity: "ERROR", message: "currency is empty", detail: "" });
    }
    return out;
  }

  function scanRequest(request, rules) {
    var out = [];
    (rules || RULES).forEach(function (rule) {
      var re = new RegExp(rule.pattern, "i");
      var targets = rule.applies_to === "any" ? SCANNABLE : [rule.applies_to];
      targets.forEach(function (field) {
        var value = request[field];
        if (typeof value !== "string") return;
        if (value.length > 100000) {
          out.push({ check: "pattern", severity: "ERROR", message: "pattern input exceeds maximum scan length", detail: "rule=" + rule.id + " field=" + field + " limit=100000" });
          return;
        }
        var match = re.exec(value);
        if (!match) return;
        out.push({ check: "pattern", severity: rule.severity, message: rule.message, detail: "rule=" + rule.id + " field=" + field + " match_length=" + match[0].length });
      });
    });
    return out;
  }

  function evaluatePolicy(request, policy, spentToday, spentLifetime) {
    var p = policy || POLICY;
    var out = [];
    var today = spentToday === undefined || spentToday === null ? 0 : spentToday;
    var lifetime = spentLifetime === undefined || spentLifetime === null ? 0 : spentLifetime;
    if (!isFiniteNumber(today) || !isFiniteNumber(lifetime) || today < 0 || lifetime < 0) {
      return [{ check: "policy", severity: "ERROR", message: "prior spend values must be finite and non-negative", detail: "" }];
    }
    if (!isPaymentRequest(request)) return out;
    var amount = request.amount;
    if (!isSafeNumber(amount)) {
      return [{ check: "policy", severity: "ERROR", message: "cannot evaluate policy without a finite numeric amount", detail: "" }];
    }
    if (p.allowed_currencies && p.allowed_currencies.length && p.allowed_currencies.indexOf(request.currency) === -1) {
      out.push({ check: "policy", severity: "ERROR", message: "currency is not allowed", detail: "allowed=" + JSON.stringify(p.allowed_currencies) });
    }
    if (p.per_action_cap != null && amount > p.per_action_cap) {
      out.push({ check: "policy", severity: "ERROR", message: "amount exceeds per-action cap", detail: "amount=" + amount + " cap=" + p.per_action_cap });
    }
    if (p.daily_cap != null && today + amount > p.daily_cap) {
      out.push({ check: "policy", severity: "ERROR", message: "amount exceeds daily cap", detail: "spent_today=" + today + " amount=" + amount + " cap=" + p.daily_cap });
    }
    if (p.lifetime_cap != null && lifetime + amount > p.lifetime_cap) {
      out.push({ check: "policy", severity: "ERROR", message: "amount exceeds lifetime cap", detail: "spent_lifetime=" + lifetime + " amount=" + amount + " cap=" + p.lifetime_cap });
    }
    var allow = p.allowlist || [];
    if (allow.length && allow.indexOf(request.recipient) === -1) {
      out.push({ check: "policy", severity: "ERROR", message: "recipient is not on the allowlist", detail: "allowlist_size=" + allow.length });
    }
    return out;
  }

  var WEIGHT = { ERROR: 40, WARN: 15 };

  function runChecks(request, opts) {
    opts = opts || {};
    var findings = validateRequest(request);
    if (request && typeof request === "object" && !Array.isArray(request)) {
      findings = findings.concat(scanRequest(request, opts.rules));
      findings = findings.concat(evaluatePolicy(request, opts.policy, opts.spent_today, opts.spent_lifetime));
    }
    var score = findings.reduce(function (sum, finding) { return sum + (WEIGHT[finding.severity] || 5); }, 0);
    score = Math.max(0, Math.min(100, score));

    var schemaErrors = findings.filter(function (finding) { return finding.check === "schema" && finding.severity === "ERROR"; });
    var errors = findings.filter(function (finding) { return finding.severity === "ERROR"; });
    var warns = findings.filter(function (finding) { return finding.severity === "WARN"; });
    var decision, reason;
    if (schemaErrors.length) {
      decision = "ESCALATE";
      reason = schemaErrors.length + " schema error(s); request is not evaluable";
    } else if (errors.length) {
      decision = "DENY";
      reason = errors.length + " policy/pattern violation(s); first: " + errors[0].message;
    } else if (warns.length) {
      decision = "ESCALATE";
      reason = warns.length + " warning(s) require human review";
    } else {
      decision = "ALLOW";
      reason = "all deterministic checks passed";
    }
    return {
      decision: decision,
      reason: reason,
      risk_score: score,
      evidence: findings,
      agent: request && typeof request === "object" && !Array.isArray(request) ? request.agent : null,
      action: request && typeof request === "object" && !Array.isArray(request) ? request.action : null,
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
