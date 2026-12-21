import type { AssessResult } from "./types";

/** Application-owned identifiers. Pass only fields your retention policy permits. */
export interface AttackAlertContext {
  service: string;
  surface: string;
  requestId?: string;
  sessionId?: string;
  actorId?: string;
  ipAddress?: string;
  inputLength?: number;
  evidenceRef?: string;
  /** Stable, non-sensitive key for grouping related events in an incident tool. */
  dedupKey?: string;
}

export interface AttackAlert extends AttackAlertContext {
  occurredAt: string;
  severity: "warning" | "error";
  score: number;
  patternsDetected: number;
  matchedCategories: string[];
  tactics: string[];
  reasons: string[];
  signals: AssessResult["signals"];
}

export interface AttackAlertOptions {
  /** Risk score at which an event is raised; defaults to 0.9. */
  minScore?: number;
}

/** Convert one assessment to a data-minimal event. Raw input is never accepted. */
export function createAttackAlert(
  assessment: AssessResult,
  context: AttackAlertContext,
  options: AttackAlertOptions = {}
): AttackAlert | null {
  const minScore = options.minScore ?? 0.9;
  if (!Number.isFinite(minScore) || minScore < 0 || minScore > 1) {
    throw new RangeError("minScore must be between 0 and 1");
  }
  if (assessment.score < minScore) return null;

  const { signals } = assessment;
  const tactics: string[] = [];
  if (assessment.patternsDetected > 0) tactics.push("pattern-match");
  if (signals.tagBlockPayload) tactics.push("tag-block");
  if (signals.interleavedInvisibles > 0) tactics.push("invisible-characters");
  if (signals.suspiciousHomoglyphs) tactics.push("homoglyphs");
  if (signals.base64DecodedText) tactics.push("base64-text");
  if (signals.truncatedForAnalysis) tactics.push("analysis-truncated");

  return {
    service: context.service,
    surface: context.surface,
    requestId: context.requestId,
    sessionId: context.sessionId,
    actorId: context.actorId,
    ipAddress: context.ipAddress,
    inputLength: context.inputLength,
    evidenceRef: context.evidenceRef,
    dedupKey: context.dedupKey,
    occurredAt: new Date().toISOString(),
    severity: assessment.hasHighSeverity ? "error" : "warning",
    score: assessment.score,
    patternsDetected: assessment.patternsDetected,
    matchedCategories: [...(assessment.matchedCategories ?? [])],
    tactics,
    reasons: [...assessment.reasons],
    signals: { ...signals },
  };
}

/** Emit to an application-owned queue or logger; delivery is outside the guard. */
export function createAttackReporter(
  emit: (alert: AttackAlert) => void,
  options: AttackAlertOptions = {}
) {
  return (assessment: AssessResult, context: AttackAlertContext): AttackAlert | null => {
    const alert = createAttackAlert(assessment, context, options);
    if (alert) emit(alert);
    return alert;
  };
}

function incidentKey(alert: AttackAlert): string {
  return (alert.dedupKey || `prompt-injection:${alert.service}:${alert.surface}`).slice(0, 255);
}

/** PagerDuty Events API v2 trigger payload. Keep the routing key server-side. */
export function toPagerDutyEvent(alert: AttackAlert, routingKey: string) {
  return {
    routing_key: routingKey,
    event_action: "trigger" as const,
    dedup_key: incidentKey(alert),
    payload: {
      summary: `Prompt injection detected in ${alert.service}`,
      source: alert.service,
      severity: alert.severity,
      timestamp: alert.occurredAt,
      component: alert.surface,
      class: "prompt-injection",
      custom_details: {
        score: alert.score,
        patternsDetected: alert.patternsDetected,
        matchedCategories: alert.matchedCategories,
        tactics: alert.tactics,
        reasons: alert.reasons,
        signals: alert.signals,
        requestId: alert.requestId,
        sessionId: alert.sessionId,
        actorId: alert.actorId,
        ipAddress: alert.ipAddress,
        inputLength: alert.inputLength,
        evidenceRef: alert.evidenceRef,
      },
    },
  };
}

/** FireHydrant Signals event for a custom event source. */
export function toFireHydrantEvent(alert: AttackAlert) {
  return {
    summary: `Prompt injection detected in ${alert.service}`,
    body: alert.reasons.join("; ") || "Prompt injection signal",
    status: "OPEN" as const,
    level: alert.severity === "error" ? "ERROR" as const : "WARN" as const,
    idempotency_key: incidentKey(alert),
    tags: [`service:${alert.service}`, "prompt-injection", ...alert.tactics],
    annotations: {
      surface: alert.surface,
      score: String(alert.score),
      patternsDetected: String(alert.patternsDetected),
      matchedCategories: alert.matchedCategories.join(","),
      requestId: alert.requestId ?? "",
      sessionId: alert.sessionId ?? "",
      actorId: alert.actorId ?? "",
      ipAddress: alert.ipAddress ?? "",
      inputLength: String(alert.inputLength ?? ""),
      evidenceRef: alert.evidenceRef ?? "",
    },
  };
}
