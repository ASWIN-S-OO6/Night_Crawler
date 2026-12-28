use crate::types::AiPlan;
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// The smallest token budget the client will request for a decision.
const MIN_DECISION_TOKENS: u32 = 512;

/// The largest token budget the client will escalate to.
const MAX_DECISION_TOKENS: u32 = 32_000;

/// How many times a decision may be re-issued with a larger token budget
/// when the provider spent the whole budget on reasoning instead of
/// answering.
const MAX_TOKEN_ESCALATIONS: u32 = 2;

/// OpenAI-compatible client for the NVIDIA NIM API (https://integrate.api.nvidia.com/v1).
#[derive(Clone)]
pub struct NvClient {
    http: reqwest::Client,
    base_url: String,
    key: String,
    pub model: String,
    /// Whether to ask the provider to switch its reasoning mode off.
    ///
    /// Nemotron's reasoning variants spend the entire `max_tokens` budget on
    /// `reasoning_content` and can leave `content: null` behind, which
    /// truncates the JSON the agent asked for into an unparseable
    /// half-object. The provider honours
    /// `chat_template_kwargs: {"enable_thinking": false}`, so the client
    /// sends it by default.
    ///
    /// An endpoint that does not understand the parameter rejects the
    /// request with HTTP 400; the flag then flips off for the rest of the
    /// process and the parameter is omitted, so the client keeps working
    /// against providers that predate it.
    disable_thinking: Arc<AtomicBool>,
}

/// A verified model choice from `connect_and_select`.
pub struct Selected {
    pub model: String,
    pub note: String,
}

/// The token accounting for one AI call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// Tokens consumed by the prompt.
    pub prompt_tokens: u64,
    /// Tokens produced by the model.
    pub completion_tokens: u64,
}

impl Usage {
    /// Total tokens consumed.
    pub fn total(&self) -> u64 {
        self.prompt_tokens + self.completion_tokens
    }
}

/// The result of a tracked chat call.
#[derive(Debug, Clone)]
pub struct ChatOutcome {
    /// The model's reply.
    pub text: String,
    /// The token accounting for the call.
    pub usage: Usage,
    /// The provider's `finish_reason` (`stop`, `length`, …).
    pub finish_reason: String,
    /// The provider's `reasoning_content`, when the model emitted any.
    ///
    /// This is kept separate from [`ChatOutcome::text`] on purpose: the
    /// reasoning trace is prose, and feeding it to a JSON parser is how a
    /// reasoning model turns a good answer into an "unparseable decision".
    pub reasoning: String,
    /// The provider stopped because the token budget ran out — the reply may
    /// be cut off mid-object.
    pub truncated: bool,
    /// How many HTTP attempts the call took.
    pub attempts: u32,
}

impl ChatOutcome {
    /// Whether the model produced a usable final answer.
    pub fn has_content(&self) -> bool {
        !self.text.trim().is_empty()
    }
}

/// The engagement budget for AI calls.
///
/// Ported from ARTEX's `agent/budget.go`. ARTEX keeps a ledger of the
/// tokens and turns an engagement has spent, and — crucially — a *wrap-up
/// margin*: when the budget approaches its ceiling the agent stops opening
/// new routes and consolidates what it already has, rather than being cut
/// off mid-investigation with nothing written down.
///
/// Night Crawler's ledger is deliberately simple and deterministic: it
/// counts turns and tokens, and the decision loop consults it before every
/// AI call.
#[derive(Debug, Clone)]
pub struct BudgetLedger {
    /// Maximum number of AI turns.
    pub max_turns: usize,
    /// Maximum number of prompt tokens.
    pub max_prompt_tokens: u64,
    /// Maximum number of completion tokens.
    pub max_completion_tokens: u64,
    /// Turns consumed so far.
    pub turns: usize,
    /// Prompt tokens consumed so far.
    pub prompt_tokens: u64,
    /// Completion tokens consumed so far.
    pub completion_tokens: u64,
}

impl Default for BudgetLedger {
    fn default() -> Self {
        // Deliberately conservative: a free-tier NVIDIA endpoint must not
        // be exhausted by a long engagement before any conclusion is
        // written down.
        BudgetLedger {
            max_turns: 40,
            max_prompt_tokens: 400_000,
            max_completion_tokens: 120_000,
            turns: 0,
            prompt_tokens: 0,
            completion_tokens: 0,
        }
    }
}

impl BudgetLedger {
    /// Build a ledger with explicit caps.
    pub fn new(max_turns: usize, max_prompt_tokens: u64, max_completion_tokens: u64) -> Self {
        BudgetLedger {
            max_turns,
            max_prompt_tokens,
            max_completion_tokens,
            turns: 0,
            prompt_tokens: 0,
            completion_tokens: 0,
        }
    }

    /// Record that one AI turn was consumed.
    pub fn note_turn(&mut self) {
        self.turns += 1;
    }

    /// Record the token accounting of one AI call.
    pub fn note_usage(&mut self, usage: Usage) {
        self.prompt_tokens += usage.prompt_tokens;
        self.completion_tokens += usage.completion_tokens;
    }

    /// Turns still available.
    pub fn turns_left(&self) -> usize {
        self.max_turns.saturating_sub(self.turns)
    }

    /// Prompt tokens still available.
    pub fn prompt_tokens_left(&self) -> u64 {
        self.max_prompt_tokens.saturating_sub(self.prompt_tokens)
    }

    /// Completion tokens still available.
    pub fn completion_tokens_left(&self) -> u64 {
        self.max_completion_tokens
            .saturating_sub(self.completion_tokens)
    }

    /// Is the budget exhausted?
    pub fn exhausted(&self) -> bool {
        self.turns >= self.max_turns
            || self.prompt_tokens >= self.max_prompt_tokens
            || self.completion_tokens >= self.max_completion_tokens
    }

    /// Should the agent switch to wrap-up?
    ///
    /// The margin is expressed in *turns*: when fewer than `margin` turns
    /// remain, the agent stops opening new routes and consolidates what it
    /// has. This is ARTEX's "wrap-up takes top priority" rule expressed as
    /// a budget check.
    pub fn should_wrap_up(&self, margin: usize) -> bool {
        self.exhausted() || self.turns_left() <= margin
    }

    /// The fraction of the prompt budget consumed, in `0.0 ..= 1.0`.
    pub fn prompt_fraction(&self) -> f64 {
        if self.max_prompt_tokens == 0 {
            return 1.0;
        }
        (self.prompt_tokens as f64 / self.max_prompt_tokens as f64).min(1.0)
    }

    /// A one-line summary for the decision prompt.
    pub fn summary_line(&self) -> String {
        format!(
            "BUDGET: turn {}/{} | prompt tokens {}/{} ({:.0}%) | completion tokens {}/{} | {}",
            self.turns,
            self.max_turns,
            self.prompt_tokens,
            self.max_prompt_tokens,
            self.prompt_fraction() * 100.0,
            self.completion_tokens,
            self.max_completion_tokens,
            if self.exhausted() {
                "EXHAUSTED — wrap up now"
            } else if self.should_wrap_up(2) {
                "nearly exhausted — consolidate"
            } else {
                "healthy"
            }
        )
    }
}

/// Pull ONLY the final content (never the reasoning/thinking) — used for
/// the written report where chain-of-thought must not leak.
pub fn message_content_only(msg: &Value) -> Option<String> {
    let content = msg.get("content").and_then(|c| c.as_str()).unwrap_or("");
    if content.trim().is_empty() {
        None
    } else {
        Some(content.to_string())
    }
}

/// Pull the assistant text out of an OpenAI/NIM completion message.
/// Modern reasoning models (GLM, GPT-OSS, Nemotron reasoning variants) put
/// their thinking into `reasoning_content` and may leave `content` null —
/// handle both.
pub fn message_text(msg: &Value) -> Option<String> {
    let content = msg.get("content").and_then(|c| c.as_str()).unwrap_or("");
    let reasoning = msg
        .get("reasoning_content")
        .and_then(|c| c.as_str())
        .unwrap_or("");
    let joined = match (content.trim().is_empty(), reasoning.trim().is_empty()) {
        (false, false) => format!("{}\n{}", content, reasoning),
        (false, true) => content.to_string(),
        (true, false) => reasoning.to_string(),
        (true, true) => String::new(),
    };
    if joined.trim().is_empty() {
        None
    } else {
        Some(joined)
    }
}

/// The state of a JSON scan at the end of a string.
struct JsonScan {
    /// A string literal was still open when the text ended.
    open_string: bool,
    /// The open brackets, in the order they were opened.
    ///
    /// The *stack* matters, not just a count: an array closes with `]` and
    /// an object with `}`, so a truncated plan nested in an array cannot be
    /// repaired by appending a brace.
    stack: Vec<u8>,
    /// The byte offset just past the closing brace of the top-level
    /// object, when the object closed cleanly.
    ///
    /// This matters: a reply wrapped in prose or a markdown fence has
    /// content *after* the object, and `serde_json::from_str` rejects the
    /// trailing text. The scanner finds where the object actually ends so
    /// the parser can be handed exactly the object.
    closed_at: Option<usize>,
    /// The offsets of the commas that separate the top-level members.
    ///
    /// A reply that was cut off in the middle of a member — `"round":` with
    /// no value — is repaired by dropping that member and closing the
    /// structure at the previous member boundary.
    top_commas: Vec<usize>,
}

/// Walk a JSON fragment and report where it ended.
fn scan_json(fragment: &str) -> JsonScan {
    let bytes = fragment.as_bytes();
    let mut open_string = false;
    let mut escaped = false;
    let mut stack: Vec<u8> = Vec::new();
    let mut top_commas: Vec<usize> = Vec::new();

    for (i, &b) in bytes.iter().enumerate() {
        if open_string {
            if escaped {
                escaped = false;
                continue;
            }
            match b {
                b'\\' => escaped = true,
                b'"' => open_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => open_string = true,
            b'{' | b'[' => stack.push(b),
            b'}' | b']' => {
                stack.pop();
                if stack.is_empty() {
                    // The top-level object closed: everything after this
                    // point is prose, not JSON.
                    return JsonScan {
                        open_string: false,
                        stack,
                        closed_at: Some(i + 1),
                        top_commas,
                    };
                }
            }
            b',' if stack.len() == 1 => top_commas.push(i),
            _ => {}
        }
    }
    JsonScan {
        open_string,
        stack,
        closed_at: None,
        top_commas,
    }
}

/// Close the brackets that are still open, in reverse order.
fn close_brackets(stack: &[u8]) -> String {
    let mut out = String::new();
    for &b in stack.iter().rev() {
        out.push(if b == b'[' { ']' } else { '}' });
    }
    out
}

/// Extract the first complete JSON object from a model reply.
///
/// Models routinely wrap their JSON in prose ("Here is the plan:") or a
/// markdown fence. A strict `serde_json::from_str` rejects all of those and
/// the agent treats the turn as a failure, even though the model produced a
/// perfectly good plan. The extractor walks the text for the first `{` and
/// then tracks string state and brace depth, so a `}` inside a string
/// literal cannot end the object early.
///
/// A reply that was cut off by the token budget (`finish_reason: "length"`)
/// is repaired rather than discarded: the open string is closed, the braces
/// are balanced, and a trailing member that never received a value is
/// dropped. The repaired object is *partial*, so the caller still treats a
/// truncated plan as suspect — but it recovers the fields that did arrive
/// instead of throwing the whole turn away.
pub fn extract_json_object(text: &str) -> Option<Value> {
    // Models sometimes wrap the object in prose that itself contains a
    // brace. Try every `{` in order and take the first one that yields a
    // usable object.
    for (start, _) in text.match_indices('{') {
        if let Some(v) = extract_from(&text[start..]) {
            return Some(v);
        }
    }
    None
}

/// Extract the JSON object that starts at the beginning of `candidate`.
fn extract_from(candidate: &str) -> Option<Value> {
    let scan = scan_json(candidate);

    // A complete object parses directly — but only the object itself, not
    // the prose or markdown fence that may follow it.
    if let Some(end) = scan.closed_at {
        if let Ok(v) = serde_json::from_str::<Value>(&candidate[..end]) {
            return Some(v);
        }
    }

    // The object was cut off. Repair it:
    //   1. close the string that was still open,
    //   2. close the brackets that were still open, in reverse order.
    let mut repaired = String::from(candidate);
    if scan.open_string {
        repaired.push('"');
    }
    repaired.push_str(&close_brackets(&scan.stack));
    if let Ok(v) = serde_json::from_str::<Value>(&repaired) {
        return Some(v);
    }

    // Still invalid — the truncation happened in the middle of a member
    // (a key that never got its value, or a key that was itself cut off).
    // Drop the trailing member and close the structure at the previous
    // member boundary.
    for &comma in scan.top_commas.iter().rev() {
        let head = candidate[..comma].trim_end();
        let sub = scan_json(head);
        let mut attempt = String::from(head);
        attempt.push_str(&close_brackets(&sub.stack));
        if let Ok(v) = serde_json::from_str::<Value>(&attempt) {
            return Some(v);
        }
    }
    None
}

impl NvClient {
    pub fn new(base_url: &str, key: &str, model: &str) -> Self {
        NvClient {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(600))
                .connect_timeout(Duration::from_secs(20))
                .build()
                .expect("reqwest client"),
            base_url: base_url.trim_end_matches('/').to_string(),
            key: key.to_string(),
            model: model.to_string(),
            disable_thinking: Arc::new(AtomicBool::new(true)),
        }
    }

    /// Whether this client can actually reach a provider.
    ///
    /// The agent holds a *dummy* client (`base_url = ""`) when no
    /// provider was configured, so that the type stays uniform. A dummy
    /// client is not a failed provider — it is **no** provider. Left
    /// unchecked, a request to it failed inside `reqwest`'s builder with
    /// the opaque message *"builder error"*, which the agent then
    /// retried four times with 4/10/20-second backoffs. That turned
    /// *"there is no AI configured"* into a misleading network failure
    /// and, in the adjudication, cost roughly 34 seconds per role per
    /// candidate — twenty-four minutes of sleeping before the engine's
    /// deterministic gate could decide anything.
    ///
    /// The guard turns that silence into an honest statement.
    pub fn is_configured(&self) -> bool {
        !self.base_url.trim().is_empty() && !self.key.trim().is_empty()
    }

    /// Build the chat request body.
    ///
    /// The `chat_template_kwargs` block is what keeps a reasoning model from
    /// spending the whole token budget on its thinking and returning
    /// `content: null`. It is dropped automatically if the provider rejects
    /// it (see [`NvClient::chat_raw`]).
    fn request_body(&self, system: &str, user: &str, temperature: f32, max_tokens: u32) -> Value {
        let mut body = json!({
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user}
            ],
            "temperature": temperature,
            "top_p": 0.9,
            "max_tokens": max_tokens,
        });
        if self.disable_thinking.load(Ordering::Relaxed) {
            body["chat_template_kwargs"] = json!({"enable_thinking": false});
        }
        body
    }

    /// A masked preview of the API key, safe to display in the UI.
    pub fn key_preview(&self) -> String {
        let keep = self.key.len().min(8);
        if self.key.is_empty() {
            "(empty)".to_string()
        } else {
            format!("{}****", &self.key[..keep])
        }
    }

    /// The configured base URL.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub async fn list_models(&self) -> Result<Vec<String>> {
        let url = format!("{}/models", self.base_url);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.key)
            .send()
            .await
            .context("NVIDIA /models request failed")?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!(
                "NVIDIA API HTTP {}: {}",
                status,
                api_error_detail(&body)
            ));
        }
        let v: Value = resp.json().await.context("bad /models JSON")?;
        let mut out = Vec::new();
        if let Some(data) = v.get("data").and_then(|d| d.as_array()) {
            for m in data {
                if let Some(id) = m.get("id").and_then(|i| i.as_str()) {
                    let l = id.to_ascii_lowercase();
                    // Only return NVIDIA models (nvidia/ prefix or nemotron/llama-3.1-nemotron)
                    if l.starts_with("nvidia/") || l.contains("nemotron") {
                        out.push(id.to_string());
                    }
                }
            }
        }
        Ok(out)
    }

    /// List models, then find one that actually completes a chat (the account
    /// may only have access to some families; listed models may be EOL).
    /// Updates `self.model` to the verified working model.
    /// Returns (full model list, selected model + verification note).
    pub async fn connect_and_select(
        &mut self,
        preferred: Option<String>,
    ) -> Result<(Vec<String>, Selected)> {
        let models = self.list_models().await?;
        let (model, note) = self
            .auto_select(&models, preferred.clone())
            .await
            .map_err(|e| anyhow!("models listed ({}) but none usable: {}", models.len(), e))?;
        self.model = model.clone();
        Ok((models, Selected { model, note }))
    }

    /// Try the preferred model first, then ranked candidates from the list,
    /// pinging each until one actually responds. EOL models (HTTP 410),
    /// access-denied models, and dead listings are skipped with a note.
    async fn auto_select(
        &self,
        models: &[String],
        preferred: Option<String>,
    ) -> Result<(String, String)> {
        let mut tried: Vec<String> = Vec::new();
        let mut last_err = String::new();

        for cand in candidates(models, preferred.clone()) {
            if tried.iter().any(|t| t == &cand) {
                continue;
            }
            tried.push(cand.clone());
            match tokio::time::timeout(Duration::from_secs(90), self.ping(&cand)).await {
                Ok(Ok(())) => {
                    let is_preferred = preferred.as_deref() == Some(cand.as_str());
                    let note = if is_preferred {
                        format!("chat verified against {}", cand)
                    } else {
                        format!("chat verified against {} (auto-selected)", cand)
                    };
                    return Ok((cand, note));
                }
                Ok(Err(e)) => last_err = format!("{}: {}", cand, e),
                Err(_) => last_err = format!("{}: ping timed out", cand),
            }
        }
        Err(anyhow!(
            "no usable chat model among {} candidates ({})",
            tried.len(),
            last_err
        ))
    }

    /// Health check: verifies the key can actually run a completion against
    /// the given model. Reasoning models need token headroom, so this uses
    /// a generous budget.
    pub async fn ping(&self, model: &str) -> Result<()> {
        if !self.is_configured() {
            return Err(anyhow!(
                "no NVIDIA provider is configured (base_url or api_key is empty)"
            ));
        }
        let url = format!("{}/chat/completions", self.base_url);
        let mut body = json!({
            "model": model,
            "messages": [
                {"role": "user", "content": "Reply with exactly: OK"}
            ],
            "temperature": 0.0,
            "max_tokens": 2048,
        });
        if self.disable_thinking.load(Ordering::Relaxed) {
            body["chat_template_kwargs"] = json!({"enable_thinking": false});
        }
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.key)
            .json(&body)
            .send()
            .await
            .context("chat ping request failed")?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(anyhow!(
                "chat ping failed (HTTP {}): {}",
                status,
                api_error_detail(&text)
            ));
        }
        let v: Value = resp.json().await.context("bad ping JSON")?;
        if let Some(_text) = v.pointer("/choices/0/message").and_then(message_text) {
            return Ok(());
        }
        Err(anyhow!("chat ping returned no content for {}", model))
    }

    /// Core chat call with retry/backoff on 429, 5xx, and network errors.
    pub async fn chat(
        &self,
        system: &str,
        user: &str,
        temperature: f32,
        max_tokens: u32,
    ) -> Result<String> {
        self.chat_with_timeout(
            system,
            user,
            temperature,
            max_tokens,
            Duration::from_secs(600),
        )
        .await
    }

    /// A chat call that charges a [`BudgetLedger`] and returns the token
    /// accounting alongside the reply.
    ///
    /// The ledger is charged *once* for the whole call (including internal
    /// retries), because a retry consumed the same operational budget even
    /// though it was not billed twice.
    pub async fn chat_tracked(
        &self,
        system: &str,
        user: &str,
        temperature: f32,
        max_tokens: u32,
        budget: &mut BudgetLedger,
    ) -> Result<ChatOutcome> {
        budget.note_turn();
        let outcome = self
            .chat_raw(
                system,
                user,
                temperature,
                max_tokens,
                Duration::from_secs(600),
            )
            .await?;
        budget.note_usage(outcome.usage);
        Ok(outcome)
    }

    /// A chat call that issues the request and escalates the token budget
    /// when the provider spent it on reasoning instead of answering.
    ///
    /// The reasoning models on NVIDIA's catalogue answer with
    /// `reasoning_content` and, when the budget is small, with
    /// `content: null` and `finish_reason: "length"`. The agent then saw an
    /// empty decision, counted a failure, and — after two of them —
    /// abandoned the model for the rest of the engagement. This method
    /// recognises that shape and re-issues the request with a larger budget
    /// instead of treating it as a model failure.
    pub async fn chat_raw(
        &self,
        system: &str,
        user: &str,
        temperature: f32,
        max_tokens: u32,
        timeout: Duration,
    ) -> Result<ChatOutcome> {
        let mut tokens = max_tokens.max(MIN_DECISION_TOKENS);
        let mut escalations = 0u32;

        loop {
            let outcome = self
                .chat_once(system, user, temperature, tokens, timeout)
                .await?;

            // The provider answered, but only with its reasoning trace: the
            // token budget was consumed before any final content was
            // produced. Give it more room.
            if !outcome.has_content()
                && !outcome.reasoning.trim().is_empty()
                && escalations < MAX_TOKEN_ESCALATIONS
            {
                escalations += 1;
                tokens = tokens.saturating_mul(4).min(MAX_DECISION_TOKENS);
                continue;
            }

            // A truncated reply that *did* carry content is returned as-is:
            // the caller repairs the partial JSON rather than losing the
            // fields that arrived.
            return Ok(outcome);
        }
    }

    /// One HTTP round-trip against the chat endpoint.
    async fn chat_once(
        &self,
        system: &str,
        user: &str,
        temperature: f32,
        max_tokens: u32,
        timeout: Duration,
    ) -> Result<ChatOutcome> {
        // The single choke point for "there is no provider".
        //
        // Every caller — the planner, the specialists, the attack-path
        // generator and the three adjudication roles — reaches the model
        // through this function. Guarding here means an unconfigured
        // provider fails *immediately* and *honestly*, instead of
        // producing reqwest's opaque "builder error" (an empty base URL
        // is not a URL) four times over with 4/10/20-second backoffs
        // between attempts.
        if !self.is_configured() {
            return Err(anyhow!(
                "no NVIDIA provider is configured (base_url or api_key is empty)"
            ));
        }
        let body = self.request_body(system, user, temperature, max_tokens);
        let url = format!("{}/chat/completions", self.base_url);
        const MAX_ATTEMPTS: u32 = 4;
        let backoffs = [4u64, 10, 20];

        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let resp = match self
                .http
                .post(&url)
                .bearer_auth(&self.key)
                .timeout(timeout)
                .json(&body)
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    if attempt < MAX_ATTEMPTS {
                        let wait = backoffs[(attempt - 1) as usize % backoffs.len()];
                        tokio::time::sleep(Duration::from_secs(wait)).await;
                        continue;
                    }
                    return Err(anyhow!(
                        "NVIDIA chat request failed after {} attempts: {}",
                        attempt,
                        e
                    ));
                }
            };

            let status = resp.status();
            if status.is_success() {
                let v: Value = resp.json().await.context("bad chat JSON")?;
                let usage = parse_usage(&v);
                let msg = v
                    .pointer("/choices/0/message")
                    .ok_or_else(|| anyhow!("no content in response: {}", truncate_value(&v)))?;
                let finish_reason = v
                    .pointer("/choices/0/finish_reason")
                    .and_then(|f| f.as_str())
                    .unwrap_or("")
                    .to_string();
                let reasoning = msg
                    .get("reasoning_content")
                    .and_then(|c| c.as_str())
                    .unwrap_or("")
                    .to_string();
                // Only the final content is the model's answer. The
                // reasoning trace is prose; feeding it to a JSON parser is
                // how a reasoning model turns a good answer into an
                // "unparseable decision".
                let text = message_content_only(msg).unwrap_or_default();
                return Ok(ChatOutcome {
                    text,
                    usage,
                    finish_reason: finish_reason.clone(),
                    reasoning,
                    truncated: finish_reason == "length",
                    attempts: attempt,
                });
            }

            let err_body = resp.text().await.unwrap_or_default();
            let code = status.as_u16();

            // A provider that does not know `chat_template_kwargs` rejects
            // the request. Drop the parameter and try again rather than
            // failing the engagement over an optimisation.
            if code == 400
                && self.disable_thinking.load(Ordering::Relaxed)
                && (err_body.contains("chat_template_kwargs")
                    || err_body.contains("enable_thinking"))
            {
                self.disable_thinking.store(false, Ordering::Relaxed);
                continue;
            }

            let retryable = code == 429 || code == 408 || code >= 500;
            if retryable && attempt < MAX_ATTEMPTS {
                let wait = backoffs[(attempt - 1) as usize % backoffs.len()];
                tokio::time::sleep(Duration::from_secs(wait)).await;
                continue;
            }
            return Err(anyhow!(
                "NVIDIA API HTTP {}: {}",
                code,
                api_error_detail(&err_body)
            ));
        }
    }

    /// Like [`NvClient::chat_raw`], but returns the token usage the
    /// provider reported.
    pub async fn chat_with_usage(
        &self,
        system: &str,
        user: &str,
        temperature: f32,
        max_tokens: u32,
        timeout: Duration,
    ) -> Result<(String, Usage)> {
        let outcome = self
            .chat_raw(system, user, temperature, max_tokens, timeout)
            .await?;
        if outcome.has_content() {
            return Ok((outcome.text, outcome.usage));
        }
        // No final content: fall back to the reasoning trace so a caller
        // that only needs *some* signal (the health check) still works.
        let text = message_text(&json!({
            "content": outcome.text,
            "reasoning_content": outcome.reasoning,
        }))
        .ok_or_else(|| anyhow!("empty content from NVIDIA chat completion"))?;
        Ok((text, outcome.usage))
    }

    /// Like `chat`, but with a per-request timeout override (long reports on
    /// slow/free tiers can legitimately exceed the default budget).
    pub async fn chat_with_timeout(
        &self,
        system: &str,
        user: &str,
        temperature: f32,
        max_tokens: u32,
        timeout: Duration,
    ) -> Result<String> {
        let (text, _usage) = self
            .chat_with_usage(system, user, temperature, max_tokens, timeout)
            .await?;
        Ok(text)
    }

    /// Legacy decision API kept for compatibility: module plan.
    pub async fn plan(&self, snapshot: &Value) -> Result<AiPlan> {
        let plan = crate::agent::plan_modules(self, snapshot).await?;
        Ok(AiPlan {
            modules: plan.modules,
            priorities: plan.priorities,
            rationale: plan.rationale,
            model: self.model.clone(),
        })
    }
}

/// Model candidate ordering for auto-selection: preferred first, then the
/// best chat models we can find in the account's list.
/// ONLY NVIDIA models are prioritized - no OpenAI/gpt-oss, no other vendors.
fn candidates(models: &[String], preferred: Option<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(p) = preferred {
        if !p.is_empty() {
            out.push(p);
        }
    }

    let is_chat_model = |id: &str| {
        let l = id.to_ascii_lowercase();
        !(l.contains("embed")
            || l.contains("rerank")
            || l.contains("reranker")
            || l.contains("guard")
            || l.contains("safety")
            || l.contains("reward")
            || l.contains("vision")
            || l.contains("vlm")
            || l.contains("ocr")
            || l.contains("deplot")
            || l.contains("nvclip")
            || l.contains("neva")
            || l.contains("vila")
            || l.contains("cosmos")
            || l.contains("riva")
            || l.contains("parse")
            || l.contains("translate")
            || l.contains("detector")
            || l.contains("muse")
            || l.contains("diffusion")
            || l.contains("starcoder")
            || l.contains("codegemma")
            || l.contains("recurrentgemma")
            || l.contains("fuyu")
            || l.contains("kosmos")
            || l.contains("gemma-2b"))
    };

    let score = |id: &str| {
        let l = id.to_ascii_lowercase();
        let mut s = 0i32;
        // ---- Vendor tier -----------------------------------------------------
        // NVIDIA models are the only sanctioned brains for NightCrawler. Give
        // them an unconditional tier advantage so a non-NVIDIA model can never
        // outrank an NVIDIA one during auto-selection, no matter how attractive
        // its name looks. Non-NVIDIA models remain selectable only as a last
        // resort (deep penalty, not a hard exclusion).
        let is_nvidia = l.starts_with("nvidia/") || l.contains("nemotron");
        if is_nvidia {
            s += 200;
        } else {
            s -= 500;
        }
        // ONLY NVIDIA models are prioritized - 2026 NVIDIA lineup
        // nemotron-3.5-lightning-30b-a3b is the default fast reasoning model
        if l.contains("nemotron-3.5") && l.contains("lightning") {
            s += 150;
        } else if l.contains("nemotron-3") && l.contains("lightning") {
            s += 140;
        } else if l.contains("nemotron") && (l.contains("super") || l.contains("lightning")) {
            s += 100;
        } else if l.contains("nemotron") && l.contains("instruct") {
            s += 75;
        } else if l.contains("nemotron") {
            s += 60;
        }
        if l.contains("llama-3.1-nemotron") {
            s += 68;
        }
        if l.contains("llama-3.3") || l.contains("llama-3.1") {
            s += 55;
        }
        // Penalize non-NVIDIA models heavily
        if l.contains("gpt-oss") {
            s -= 100;
        }
        if l.contains("glm") {
            s -= 50;
        }
        if l.contains("qwen") {
            s -= 50;
        }
        if l.contains("gemma") {
            s -= 30;
        }
        if l.contains("kimi") {
            s -= 50;
        }
        if l.contains("llama") && !l.contains("nemotron") {
            s -= 40;
        }
        if l.contains("mistral") {
            s -= 40;
        }
        if l.contains("mixtral") {
            s -= 40;
        }
        if l.contains("jamba") {
            s -= 40;
        }
        if l.contains("yi") {
            s -= 30;
        }
        if l.contains("dbrx") {
            s -= 30;
        }
        if l.contains("palmyra") {
            s -= 30;
        }
        if l.contains("glm") {
            s -= 50;
        }
        if l.contains("starcoder") {
            s -= 30;
        }
        if l.contains("codegemma") {
            s -= 30;
        }
        if l.contains("fuyu") {
            s -= 30;
        }
        if l.contains("kosmos") {
            s -= 30;
        }
        if l.contains("deplot") {
            s -= 30;
        }
        if l.contains("nvclip") {
            s -= 30;
        }
        if l.contains("neva") {
            s -= 30;
        }
        if l.contains("vila") {
            s -= 30;
        }
        if l.contains("cosmos") {
            s -= 30;
        }
        if l.contains("riva") {
            s -= 30;
        }
        if l.contains("parse") {
            s -= 30;
        }
        if l.contains("translate") {
            s -= 30;
        }
        if l.contains("detector") {
            s -= 30;
        }
        if l.contains("muse") {
            s -= 30;
        }
        if l.contains("diffusion") {
            s -= 30;
        }
        if l.contains("starcoder") {
            s -= 30;
        }
        if l.contains("codegemma") {
            s -= 30;
        }
        if l.contains("recurrentgemma") {
            s -= 30;
        }
        if l.contains("fuyu") {
            s -= 30;
        }
        if l.contains("kosmos") {
            s -= 30;
        }
        if l.contains("gemma") {
            s -= 30;
        }
        if l.contains("bloom") {
            s -= 30;
        }
        if l.contains("opt") {
            s -= 30;
        }
        if l.contains("falcon") {
            s -= 30;
        }
        if l.contains("mpt") {
            s -= 30;
        }
        if l.contains("redpajama") {
            s -= 30;
        }
        if l.contains("pythia") {
            s -= 30;
        }
        if l.contains("dolly") {
            s -= 30;
        }
        if l.contains("vicuna") {
            s -= 30;
        }
        if l.contains("alpaca") {
            s -= 30;
        }
        if l.contains("koala") {
            s -= 30;
        }
        // chat-capable markers
        if l.contains("instruct") || l.contains("-it") || l.contains("chat") {
            s += 15;
        }
        // penalize mega MoE / ultra sizes (slow on free tier)
        if l.contains("550b") || l.contains("340b") || l.contains("253b") || l.contains("ultra") {
            s -= 30;
        }
        s
    };

    let mut ranked: Vec<(i32, String)> = models
        .iter()
        .filter(|m| is_chat_model(m))
        .map(|m| (score(m), m.clone()))
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));

    for (_, m) in ranked.into_iter().take(12) {
        out.push(m);
    }
    out
}

/// Extract the token accounting from an OpenAI/NIM chat response.
///
/// The provider is not required to report usage, and some free-tier
/// deployments omit it entirely — a missing block is therefore reported as
/// zero rather than as an error.
fn parse_usage(v: &Value) -> Usage {
    let get = |k: &str| -> u64 {
        v.pointer(&format!("/usage/{k}"))
            .and_then(|x| x.as_u64())
            .unwrap_or(0)
    };
    Usage {
        prompt_tokens: get("prompt_tokens"),
        completion_tokens: get("completion_tokens"),
    }
}

/// Pull a human-readable error message out of OpenAI/NIM error bodies.
fn api_error_detail(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        for path in ["/error/message", "/error", "/detail", "/message", "/title"] {
            if let Some(s) = v.pointer(path).and_then(|x| x.as_str()) {
                if !s.is_empty() {
                    return s.chars().take(300).collect();
                }
            }
        }
        if let Some(obj) = v.as_object() {
            let compact = serde_json::to_string(obj).unwrap_or_default();
            return compact.chars().take(300).collect();
        }
    }
    body.chars().take(300).collect()
}

fn truncate_value(v: &Value) -> String {
    let s = v.to_string();
    s.chars().take(200).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_text_prefers_content() {
        let v: Value = serde_json::from_str(
            r#"{"content": "{\"ports\": \"top\"}", "reasoning_content": "thinking..."}"#,
        )
        .unwrap();
        assert_eq!(
            message_text(&v).unwrap(),
            "{\"ports\": \"top\"}\nthinking..."
        );
    }

    #[test]
    fn message_text_handles_null_content() {
        let v: Value =
            serde_json::from_str(r#"{"content": null, "reasoning_content": "the answer"}"#)
                .unwrap();
        assert_eq!(message_text(&v).unwrap(), "the answer");
    }

    #[test]
    fn message_text_empty_is_none() {
        let v: Value = serde_json::from_str(r#"{"content": null}"#).unwrap();
        assert!(message_text(&v).is_none());
    }

    // ---- Reasoning-model tolerance -------------------------------------

    /// A reasoning model that spent its whole budget on thinking returns
    /// `content: null` and `finish_reason: "length"`. The content-only
    /// accessor must report that there is no answer — the caller must not
    /// mistake the reasoning prose for the model's decision.
    #[test]
    fn content_only_reports_nothing_when_the_model_only_reasoned() {
        let v: Value = serde_json::from_str(
            r#"{"content": null, "reasoning_content": "I should run a port scan..."}"#,
        )
        .unwrap();
        assert!(message_content_only(&v).is_none());
    }

    /// The reasoning trace must never leak into the JSON parser — that is
    /// exactly how a good answer became an "unparseable decision".
    #[test]
    fn the_reasoning_trace_is_not_the_answer() {
        let reasoning = "Let me think about this. The user wants JSON. I will emit JSON.";
        let v: Value = serde_json::from_str(&format!(
            r#"{{"content": null, "reasoning_content": "{}"}}"#,
            reasoning
        ))
        .unwrap();
        assert!(message_content_only(&v).is_none());
        // The fallback accessor *does* surface the reasoning, but only as a
        // last resort and clearly separate from the final content.
        assert_eq!(message_text(&v).as_deref(), Some(reasoning));
    }

    // ---- Tolerant JSON extraction --------------------------------------

    #[test]
    fn json_extraction_handles_a_plain_object() {
        let v = extract_json_object(r#"{"action_type":"port_scan"}"#).unwrap();
        assert_eq!(v["action_type"], "port_scan");
    }

    /// Models routinely wrap their JSON in prose or a markdown fence.
    #[test]
    fn json_extraction_handles_prose_and_code_fences() {
        let reply = "Sure! Here is the plan:\n```json\n{\"action_type\":\"port_scan\",\
                     \"rationale\":\"map the ports\"}\n```\nHope that helps.";
        let v = extract_json_object(reply).unwrap();
        assert_eq!(v["action_type"], "port_scan");
        assert_eq!(v["rationale"], "map the ports");
    }

    /// A reply cut off mid-string is repaired: the fields that arrived are
    /// recovered instead of the whole turn being thrown away.
    #[test]
    fn json_extraction_repairs_a_truncated_object() {
        let reply = r#"{"goal":"map the surface","intents":[{"summary":"run the sql injection suite on the search parameter","action":"sqli_testing","why":"the surface is untested and a boolean difference was seen""#;
        let v = extract_json_object(reply).expect("truncated object must be repaired");
        assert_eq!(v["goal"], "map the surface");
        let intent = &v["intents"][0];
        assert_eq!(intent["action"], "sqli_testing");
        // The truncated `why` string is closed and kept.
        assert!(intent["why"]
            .as_str()
            .unwrap()
            .contains("boolean difference"));
    }

    /// A reply cut off *before* a member's value arrived must not produce a
    /// half-member — the trailing key is dropped.
    #[test]
    fn json_extraction_drops_a_member_that_never_got_a_value() {
        let reply = r#"{"goal":"map the surface","intents":[{"summary":"run sqli","action":"sqli_testing"}],"round":"#;
        let v = extract_json_object(reply).expect("truncated object must be repaired");
        assert_eq!(v["goal"], "map the surface");
        assert!(v.get("round").is_none());
        assert_eq!(v["intents"][0]["action"], "sqli_testing");
    }

    /// A key that was itself cut off is dropped with its incomplete value.
    #[test]
    fn json_extraction_drops_a_member_whose_key_was_cut_off() {
        let reply = r#"{"goal":"map the surface","rou"#;
        let v = extract_json_object(reply).expect("truncated object must be repaired");
        assert_eq!(v["goal"], "map the surface");
        assert_eq!(v.as_object().unwrap().len(), 1);
    }

    /// A `}` inside a string literal must not end the object early.
    #[test]
    fn json_extraction_respects_braces_inside_strings() {
        let reply = r#"{"summary":"send a UNION SELECT } payload","action":"sqli_testing"}"#;
        let v = extract_json_object(reply).unwrap();
        assert_eq!(v["action"], "sqli_testing");
        assert!(v["summary"].as_str().unwrap().contains("}"));
    }

    #[test]
    fn json_extraction_returns_none_for_prose_only() {
        assert!(extract_json_object("I am not going to answer with JSON.").is_none());
    }

    #[test]
    fn json_extraction_returns_none_for_an_empty_string() {
        assert!(extract_json_object("").is_none());
    }

    /// The request body must carry the `enable_thinking` switch, because a
    /// reasoning model otherwise consumes the whole budget and returns
    /// `content: null`.
    #[test]
    fn the_request_body_disables_thinking_by_default() {
        let client = NvClient::new("http://localhost:1/v1", "key", "model");
        let body = client.request_body("sys", "user", 0.2, 4096);
        assert_eq!(body["chat_template_kwargs"]["enable_thinking"], false);
        assert_eq!(body["max_tokens"], 4096);
        assert_eq!(body["messages"][0]["role"], "system");
        assert_eq!(body["messages"][1]["content"], "user");
    }

    /// An endpoint that rejects `chat_template_kwargs` must not break the
    /// engagement: the flag flips off and the parameter is dropped.
    #[test]
    fn the_thinking_switch_can_be_dropped_for_older_endpoints() {
        let client = NvClient::new("http://localhost:1/v1", "key", "model");
        client.disable_thinking.store(false, Ordering::Relaxed);
        let body = client.request_body("sys", "user", 0.2, 4096);
        assert!(body.get("chat_template_kwargs").is_none());
    }

    #[test]
    fn candidate_ranking_prefers_fast_chat_models() {
        let models = vec![
            "nvidia/nemotron-3-embed-1b".to_string(),
            "nvidia/llama-3.1-nemoguard-8b-content-safety".to_string(),
            "meta/llama-3.3-70b-instruct".to_string(),
            "z-ai/glm-5.3-flash".to_string(),
            "z-ai/glm-5.3".to_string(),
            "google/gemma-2b".to_string(),
            "nvidia/nemotron-3-ultra-550b-a55b".to_string(),
        ];
        let cands = candidates(&models, None);
        // NVIDIA models must always outrank non-NVIDIA models, regardless of
        // how attractive the competitor's name looks.
        let nvidia_pos = cands
            .iter()
            .position(|c| c.starts_with("nvidia/"))
            .expect("at least one NVIDIA candidate");
        let non_nvidia_pos = cands.iter().position(|c| !c.starts_with("nvidia/"));
        if let Some(p) = non_nvidia_pos {
            assert!(
                nvidia_pos < p,
                "NVIDIA candidate must rank before non-NVIDIA: {:?}",
                cands
            );
        }
        // Embedding / guard models are never chat candidates.
        assert!(!cands.iter().any(|c| c.contains("embed")));
        assert!(!cands.iter().any(|c| c.contains("guard")));
        // gemma-2b is excluded as a non-chat model.
        assert!(!cands.iter().any(|c| c.contains("gemma-2b")));
    }

    #[test]
    fn candidate_ranking_prefers_nemotron_lightning() {
        let models = vec![
            "nvidia/nemotron-3-ultra-550b-a55b".to_string(),
            "nvidia/nemotron-3.5-lightning-30b-a3b".to_string(),
            "nvidia/nemotron-3-super-49b".to_string(),
        ];
        let cands = candidates(&models, None);
        assert_eq!(cands[0], "nvidia/nemotron-3.5-lightning-30b-a3b");
    }

    #[test]
    fn preferred_model_tried_first_even_if_unlisted() {
        let cands = candidates(&[], Some("my/custom-model".into()));
        assert_eq!(cands[0], "my/custom-model");
    }
}
