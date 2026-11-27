#!/var/ossec/framework/python/bin/python3
# -*- coding: utf-8 -*-
"""
Athena GCP Security & Operations Report

Purpose:
  Dedicated Google Cloud Platform audit/activity reporting module for Athena/Wazuh.
  This script intentionally follows the same email layout, font family, header/footer,
  SMTP handling, LLM JSON parsing pattern, and Athena AI presentation style used by
  reports_siem.py.

Usage:
  python reports_gcp.py daily
  python reports_gcp.py weekly
  python reports_gcp.py monthly
  python reports_gcp.py custom <recipients_optional_ignored> <start_time> <end_time>

Expected source fields:
  data.integration: gcp
  data.gcp.* from Google Cloud Audit Logs
"""

import json
import sys
import time
import os
import smtplib
import html
from reports_compliance import events_url_from_filters
from datetime import datetime, timedelta, timezone
from urllib.parse import quote
from email.message import EmailMessage
from email.utils import formataddr
from dotenv import load_dotenv

load_dotenv()

# === CONFIGURATION FROM ENVIRONMENT ===
ATHENA_NAME = os.getenv("ATHENA_NAME", "Athena SOC")
TENANT_NAME = os.getenv("TENANT_NAME", "test.athenasecuritygrp.com")
ATHENA_WEBSITE = os.getenv("ATHENA_WEBSITE", "https://athenasoftwaregroup.ai/")
ATHENA_DOCS = os.getenv("ATHENA_DOCS", "https://athenasoftwaregroup.ai/")
ATHENA_SUPPORT = os.getenv("ATHENA_SUPPORT", "alerts@athena.athenasecuritygrp.com")
DASHBOARD_BASE_URL = os.getenv("DASHBOARD_BASE_URL", "")

# === SMTP CONFIGURATION ===
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.office365.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "true").lower() == "true"
SMTP_USE_SSL = os.getenv("SMTP_USE_SSL", "false").lower() == "true"
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "alerts@athenasoftwaregrp.com")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("SMTP_FROM", "alerts@athena.athenasecuritygrp.com")
SMTP_RECIPIENT = [r.strip() for r in os.getenv("SMTP_RECIPIENT", "secops@athena.athenasecuritygrp.com").split(",") if r.strip()]

# === REPORT MODULE TOGGLE ===
REPORT_GCP_ENABLED = os.getenv("REPORT_GCP_ENABLED", "true").lower() == "true"

# === LLM CONFIGURATION ===
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "https://router.huggingface.co/v1").rstrip("/")
LLM_MODEL = os.getenv("LLM_MODEL", "openai/gpt-oss-120b")
LLM_API_KEY = os.getenv("LLM_API_KEY", "")
LLM_ENABLED = os.getenv("LLM_ENABLED", "true").lower() == "true"
HF_ORG_NAME = os.getenv("HF_ORG_NAME", "").strip()
LLM_CHAT_URL = f"{LLM_BASE_URL}/chat/completions"

# === ELASTICSEARCH / OPENSEARCH CONFIGURATION ===
ES_HOST = os.getenv("ES_HOST", "https://localhost:9200")
ES_USERNAME = os.getenv("ES_USERNAME", "")
ES_PASSWORD = os.getenv("ES_PASSWORD", "")
ES_INDEX_PATTERN = os.getenv("ES_INDEX_PATTERN_GCP", os.getenv("ES_INDEX_PATTERN_SIEM", "wazuh-alerts-*"))
ES_VERIFY_SSL = os.getenv("ES_VERIFY_SSL", "false").lower() == "true"

# === LOGGING ===
pwd = os.path.dirname(os.path.realpath(__file__))
log_file = f"{pwd}/logs/reporting_gcp.log"


def log(msg: str):
    now = time.strftime("%a %b %d %H:%M:%S %Z %Y")
    line = f"{now}: {msg}\n"
    print(line, end="")
    try:
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        with open(log_file, "a") as f:
            f.write(line)
    except Exception:
        pass


def build_llm_headers() -> dict:
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {LLM_API_KEY}",
    }
    if HF_ORG_NAME:
        headers["X-HF-Bill-To"] = HF_ORG_NAME
    return headers


def _parse_llm_json(ai_content, finish_reason=None):
    if finish_reason and finish_reason != "stop":
        log(f"LLM finish_reason={finish_reason!r}; output may be truncated")
    if not ai_content or not ai_content.strip():
        log("LLM returned empty content; using fallback Athena AI analysis")
        return None
    text = ai_content.strip()
    if text.startswith("```"):
        text = text[3:]
        if text.lower().startswith("json"):
            text = text[4:]
        text = text.lstrip()
        if text.endswith("```"):
            text = text[:-3].rstrip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        first = text.find("{")
        last = text.rfind("}")
        if first != -1 and last > first:
            try:
                return json.loads(text[first:last + 1])
            except json.JSONDecodeError:
                pass
    snippet = ai_content[:300].replace("\n", " ")
    log(f"Failed to parse LLM response as JSON. Raw content first 300 chars: {snippet!r}")
    return None


def es_post_search(query: dict) -> dict:
    try:
        import requests
        from requests.auth import HTTPBasicAuth
        import urllib3
        if not ES_VERIFY_SSL:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        response = requests.post(
            f"{ES_HOST}/{ES_INDEX_PATTERN}/_search",
            json=query,
            auth=HTTPBasicAuth(ES_USERNAME, ES_PASSWORD),
            verify=ES_VERIFY_SSL,
            timeout=45,
        )
        if response.status_code == 200:
            return response.json().get("aggregations", {})
        log(f"OpenSearch query failed: {response.status_code} - {response.text}")
        return {}
    except Exception as e:
        log(f"Error querying OpenSearch: {e}")
        return {}


# === DASHBOARD URL BUILDER - SAME STYLE AS SIEM SCRIPT ===
def build_dashboard_url(time_from, time_to, filters=None):
    # Prefer Ageleia: events_url_from_filters() returns "" when a filter has no
    # Ageleia equivalent, in which case we fall through to the Core URL below.
    _ag = events_url_from_filters(time_from, time_to, filters, source="wazuh")
    if _ag:
        return _ag
    base = f"{DASHBOARD_BASE_URL}/app/discover#"
    filter_rison = "!()"
    if filters:
        filter_items = []
        for f in filters:
            if f["type"] == "phrase":
                field = str(f["field"])
                value = str(f["value"])
                field_escaped = field.replace("\\", "\\\\").replace("'", "\\'")
                value_escaped = value.replace("\\", "\\\\").replace("'", "\\'")
                index_pattern_escaped = ES_INDEX_PATTERN.replace("\\", "\\\\").replace("'", "\\'")
                filter_items.append(
                    f"(meta:(alias:!n,disabled:!f,index:'{index_pattern_escaped}',key:'{field_escaped}',negate:!f,params:(query:'{value_escaped}'),type:phrase,value:'{value_escaped}'),query:(match_phrase:({field_escaped}:'{value_escaped}')))"
                )
            elif f["type"] == "range":
                field = str(f["field"])
                field_escaped = field.replace("\\", "\\\\").replace("'", "\\'")
                index_pattern_escaped = ES_INDEX_PATTERN.replace("\\", "\\\\").replace("'", "\\'")
                params = f.get("params", {})
                parts = []
                for k in ("gte", "lte", "lt"):
                    if params.get(k) is not None:
                        parts.append(f"{k}:{params.get(k)}")
                params_str = ",".join(parts)
                filter_items.append(
                    f"(meta:(alias:!n,disabled:!f,index:'{index_pattern_escaped}',key:'{field_escaped}',negate:!f,params:({params_str}),type:range),range:({field_escaped}:({params_str})))"
                )
        if filter_items:
            filter_rison = f"!({','.join(filter_items)})"
    index_pattern_escaped = ES_INDEX_PATTERN.replace("\\", "\\\\").replace("'", "\\'")
    _a = f"(columns:!(_source),filters:{filter_rison},index:'{index_pattern_escaped}',sort:!())"
    time_from_escaped = time_from.replace("'", "\\'")
    time_to_escaped = time_to.replace("'", "\\'")
    _g = f"(time:(from:'{time_from_escaped}',to:'{time_to_escaped}'))"
    _q = "(query:(language:kuery,query:''))"
    safe_chars = "()!,':"
    return f"{base}?_a={quote(_a, safe=safe_chars)}&_g={quote(_g, safe=safe_chars)}&_q={quote(_q, safe=safe_chars)}"


def calculate_previous_period(time_from, time_to, report_type):
    current_from = datetime.fromisoformat(time_from.replace("Z", "+00:00"))
    current_to = datetime.fromisoformat(time_to.replace("Z", "+00:00"))
    duration = current_to - current_from
    prev_to = current_from
    prev_from = prev_to - duration
    return prev_from.isoformat().replace("+00:00", "Z"), prev_to.isoformat().replace("+00:00", "Z")


def calculate_percentage_change(current, previous):
    if previous == 0:
        if current == 0:
            return 0, "no change"
        return 100, "increase"
    change = ((current - previous) / previous) * 100
    if change > 0:
        return change, "increase"
    if change < 0:
        return abs(change), "decrease"
    return 0, "no change"


# === GCP QUERY ===
def query_gcp_data(time_from, time_to):
    """Query GCP audit events from Wazuh/OpenSearch."""
    log(f"Executing GCP audit aggregation query on {ES_INDEX_PATTERN}")
    gcp_base_filter = [
        {"range": {"timestamp": {"gte": time_from, "lte": time_to, "format": "strict_date_optional_time"}}},
        {"term": {"data.integration": "gcp"}},
    ]
    query = {
        "size": 0,
        "query": {"bool": {"filter": gcp_base_filter}},
        "aggs": {
            "total_events": {"value_count": {"field": "rule.id"}},
            "severity_breakdown": {"terms": {"field": "data.gcp.severity", "size": 20, "missing": "UNKNOWN"}},
            "projects": {"terms": {"field": "data.gcp.resource.labels.project_id", "size": 20, "missing": "UNKNOWN"}},
            "services": {"terms": {"field": "data.gcp.protoPayload.serviceName", "size": 20, "missing": "UNKNOWN"}},
            "resource_types": {"terms": {"field": "data.gcp.resource.type", "size": 20, "missing": "UNKNOWN"}},
            "top_principals": {"terms": {"field": "data.gcp.protoPayload.authenticationInfo.principalEmail", "size": 10, "missing": "UNKNOWN"}},
            "top_methods": {"terms": {"field": "data.gcp.protoPayload.methodName", "size": 15, "missing": "UNKNOWN"}},
            "top_resources": {"terms": {"field": "data.gcp.protoPayload.resourceName", "size": 10, "missing": "UNKNOWN"}},
            "iam_changes": {
                "filter": {"bool": {"should": [
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*setIamPolicy*"}},
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*SetIamPolicy*"}},
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*createServiceAccount*"}},
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*deleteServiceAccount*"}},
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*serviceAccounts.actAs*"}}
                ], "minimum_should_match": 1}},
                "aggs": {"methods": {"terms": {"field": "data.gcp.protoPayload.methodName", "size": 10}}, "principals": {"terms": {"field": "data.gcp.protoPayload.authenticationInfo.principalEmail", "size": 10, "missing": "UNKNOWN"}}}
            },
            "service_account_activity": {
                "filter": {"wildcard": {"data.gcp.protoPayload.authenticationInfo.principalEmail": "*.gserviceaccount.com"}},
                "aggs": {"principals": {"terms": {"field": "data.gcp.protoPayload.authenticationInfo.principalEmail", "size": 10}}, "methods": {"terms": {"field": "data.gcp.protoPayload.methodName", "size": 10}}}
            },
            "compute_events": {
                "filter": {"term": {"data.gcp.protoPayload.serviceName": "compute.googleapis.com"}},
                "aggs": {"methods": {"terms": {"field": "data.gcp.protoPayload.methodName", "size": 10}}, "resources": {"terms": {"field": "data.gcp.resource.type", "size": 10, "missing": "UNKNOWN"}}}
            },
            "gke_events": {
                "filter": {"bool": {"should": [
                    {"term": {"data.gcp.protoPayload.serviceName": "container.googleapis.com"}},
                    {"term": {"data.gcp.resource.type": "k8s_cluster"}},
                    {"term": {"data.gcp.resource.type": "gke_cluster"}}
                ], "minimum_should_match": 1}},
                "aggs": {"methods": {"terms": {"field": "data.gcp.protoPayload.methodName", "size": 10}}}
            },
            "cloudsql_events": {
                "filter": {"bool": {"should": [
                    {"term": {"data.gcp.protoPayload.serviceName": "cloudsql.googleapis.com"}},
                    {"term": {"data.gcp.resource.type": "cloudsql_database"}}
                ], "minimum_should_match": 1}},
                "aggs": {"methods": {"terms": {"field": "data.gcp.protoPayload.methodName", "size": 10}}, "databases": {"terms": {"field": "data.gcp.resource.labels.database_id", "size": 10, "missing": "UNKNOWN"}}}
            },
            "network_firewall_changes": {
                "filter": {"bool": {"should": [
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*firewalls*"}},
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*routes*"}},
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*networks*"}},
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*subnetworks*"}},
                    {"term": {"data.gcp.resource.type": "gce_firewall_rule"}},
                    {"term": {"data.gcp.resource.type": "gce_route"}},
                    {"term": {"data.gcp.resource.type": "gce_subnetwork"}}
                ], "minimum_should_match": 1}},
                "aggs": {"methods": {"terms": {"field": "data.gcp.protoPayload.methodName", "size": 10}}, "principals": {"terms": {"field": "data.gcp.protoPayload.authenticationInfo.principalEmail", "size": 10, "missing": "UNKNOWN"}}}
            },
            "storage_events": {
                "filter": {"bool": {"should": [
                    {"term": {"data.gcp.protoPayload.serviceName": "storage.googleapis.com"}},
                    {"wildcard": {"data.gcp.protoPayload.methodName": "storage.*"}},
                    {"term": {"data.gcp.resource.type": "gcs_bucket"}}
                ], "minimum_should_match": 1}},
                "aggs": {"methods": {"terms": {"field": "data.gcp.protoPayload.methodName", "size": 10}}}
            },
            "failed_auth_events": {
                "filter": {"bool": {"should": [
                    {"term": {"data.gcp.protoPayload.status.code": 7}},
                    {"term": {"data.gcp.protoPayload.status.code": 16}},
                    {"terms": {"data.gcp.severity": ["ERROR", "WARNING"]}}
                ], "minimum_should_match": 1}},
                "aggs": {"principals": {"terms": {"field": "data.gcp.protoPayload.authenticationInfo.principalEmail", "size": 10, "missing": "UNKNOWN"}}, "methods": {"terms": {"field": "data.gcp.protoPayload.methodName", "size": 10}}}
            },
            "privileged_operations": {
                "filter": {"bool": {"should": [
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*setIamPolicy*"}},
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*insert*"}},
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*delete*"}},
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*update*"}},
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*patch*"}},
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*remove*"}}
                ], "minimum_should_match": 1}},
                "aggs": {"methods": {"terms": {"field": "data.gcp.protoPayload.methodName", "size": 15}}, "principals": {"terms": {"field": "data.gcp.protoPayload.authenticationInfo.principalEmail", "size": 10, "missing": "UNKNOWN"}}}
            },
            "destructive_activity": {
                "filter": {"bool": {"should": [
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*delete*"}},
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*remove*"}},
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*stop*"}},
                    {"wildcard": {"data.gcp.protoPayload.methodName": "*disable*"}}
                ], "minimum_should_match": 1}},
                "aggs": {"methods": {"terms": {"field": "data.gcp.protoPayload.methodName", "size": 15}}, "principals": {"terms": {"field": "data.gcp.protoPayload.authenticationInfo.principalEmail", "size": 10, "missing": "UNKNOWN"}}, "samples": {"top_hits": {"size": 5, "sort": [{"timestamp": {"order": "desc"}}]}}}
            },
            "recent_samples": {"top_hits": {"size": 5, "sort": [{"timestamp": {"order": "desc"}}], "_source": ["timestamp", "data.gcp.severity", "data.gcp.protoPayload.methodName", "data.gcp.protoPayload.authenticationInfo.principalEmail", "data.gcp.protoPayload.serviceName", "data.gcp.resource.type", "data.gcp.resource.labels.project_id", "data.gcp.protoPayload.resourceName", "rule.description"]}}
        }
    }
    return es_post_search(query)


def _buckets_to_dict(aggs, key):
    return {b.get("key", "UNKNOWN"): b.get("doc_count", 0) for b in aggs.get(key, {}).get("buckets", [])}


def _bucket_list(bucket_obj):
    return [(b.get("key", "UNKNOWN"), b.get("doc_count", 0)) for b in bucket_obj.get("buckets", [])]


def analyze_gcp(aggs):
    stats = {
        "total_events": aggs.get("total_events", {}).get("value", 0),
        "by_severity": _buckets_to_dict(aggs, "severity_breakdown"),
        "by_project": _buckets_to_dict(aggs, "projects"),
        "by_service": _buckets_to_dict(aggs, "services"),
        "by_resource_type": _buckets_to_dict(aggs, "resource_types"),
        "top_principals": _bucket_list(aggs.get("top_principals", {})),
        "top_methods": _bucket_list(aggs.get("top_methods", {})),
        "top_resources": _bucket_list(aggs.get("top_resources", {})),
        "sections": {},
        "recent_samples": [h.get("_source", {}) for h in aggs.get("recent_samples", {}).get("hits", {}).get("hits", [])],
    }
    for name in [
        "iam_changes", "service_account_activity", "compute_events", "gke_events",
        "cloudsql_events", "network_firewall_changes", "storage_events",
        "failed_auth_events", "privileged_operations", "destructive_activity"
    ]:
        obj = aggs.get(name, {})
        stats["sections"][name] = {
            "count": obj.get("doc_count", 0),
            "methods": _bucket_list(obj.get("methods", {})),
            "principals": _bucket_list(obj.get("principals", {})),
            "resources": _bucket_list(obj.get("resources", {})),
            "databases": _bucket_list(obj.get("databases", {})),
            "samples": [h.get("_source", {}) for h in obj.get("samples", {}).get("hits", {}).get("hits", [])],
        }
    risk_score = 0
    risk_score += stats["sections"]["iam_changes"]["count"] * 3
    risk_score += stats["sections"]["network_firewall_changes"]["count"] * 3
    risk_score += stats["sections"]["destructive_activity"]["count"] * 2
    risk_score += stats["sections"]["failed_auth_events"]["count"] * 2
    risk_score += stats["sections"]["privileged_operations"]["count"]
    if risk_score >= 50:
        risk = "Critical"
    elif risk_score >= 20:
        risk = "High"
    elif risk_score >= 5:
        risk = "Medium"
    else:
        risk = "Low"
    stats["risk_score"] = risk_score
    stats["risk_rating"] = risk
    return stats


def get_gcp_recommendations(stats):
    """Risk-based and baseline recommendations for improving GCP settings."""
    recs = []
    def add(area, priority, recommendation, benefit):
        recs.append({"area": area, "priority": priority, "recommendation": recommendation, "benefit": benefit})

    if stats["sections"]["iam_changes"]["count"] > 0:
        add("IAM", "High", "Review all IAM policy changes during this period and confirm they map to approved change requests.", "Reduces privilege escalation and unauthorized access risk.")
    else:
        add("IAM", "Medium", "Enable regular IAM review for users, groups, service accounts, and project-level roles.", "Maintains least-privilege access over time.")
    add("IAM", "High", "Avoid broad roles such as Owner, Editor, and primitive project roles; replace them with predefined or custom least-privilege roles.", "Limits blast radius if an account is compromised.")
    add("Service Accounts", "High", "Disable unused service account keys, rotate existing keys, and prefer Workload Identity/Federation where possible.", "Reduces long-lived credential exposure.")
    add("Logging", "High", "Ensure Admin Activity, Data Access, VPC Flow Logs, Firewall logs, Cloud SQL audit logs, and GKE audit logs are exported to the SIEM through centralized log sinks.", "Improves detection coverage and forensic readiness.")
    if stats["sections"]["network_firewall_changes"]["count"] > 0:
        add("Network", "High", "Validate firewall, route, subnet, and external exposure changes against approved network baselines.", "Prevents accidental public exposure and lateral movement paths.")
    else:
        add("Network", "Medium", "Review firewall rules for 0.0.0.0/0 exposure and enforce tag/service-account based rules where possible.", "Improves segmentation and internet exposure control.")
    add("Compute", "Medium", "Enable Shielded VM, OS Login, and restrict public IP usage for production Compute Engine instances.", "Hardens VM access and boot integrity.")
    add("Cloud SQL", "High", "Restrict authorized networks, enforce SSL/TLS, enable automated backups, and monitor privileged DB operations.", "Improves database confidentiality, integrity, and recovery posture.")
    add("GKE", "High", "Enable private clusters where possible, restrict control-plane authorized networks, enable Workload Identity, and review cluster-admin bindings.", "Reduces Kubernetes control-plane and privilege exposure.")
    add("Storage", "Medium", "Enforce uniform bucket-level access, public access prevention, retention policies, and object versioning for sensitive buckets.", "Protects against public leakage and destructive object changes.")
    if stats["sections"]["failed_auth_events"]["count"] > 0:
        add("Authentication", "High", "Investigate failed or denied GCP API activity by principal, source, and method.", "Identifies misconfigured automation or attempted unauthorized access.")
    add("Monitoring", "Medium", "Create SIEM alerts for setIamPolicy, service account key creation, firewall changes, Cloud SQL exposure changes, GKE role binding changes, and destructive methods.", "Converts important cloud changes into actionable SOC detections.")
    return recs[:12]


def fallback_ai_analysis(stats):
    concerns = []
    if stats["sections"]["iam_changes"]["count"]:
        concerns.append(f"IAM changes observed: {stats['sections']['iam_changes']['count']} events require change validation.")
    if stats["sections"]["network_firewall_changes"]["count"]:
        concerns.append(f"Network/firewall changes observed: {stats['sections']['network_firewall_changes']['count']} events require exposure review.")
    if stats["sections"]["destructive_activity"]["count"]:
        concerns.append(f"Destructive or removal operations observed: {stats['sections']['destructive_activity']['count']} events require operational validation.")
    if stats["sections"]["failed_auth_events"]["count"]:
        concerns.append(f"Failed or denied activity observed: {stats['sections']['failed_auth_events']['count']} events should be reviewed.")
    if not concerns:
        concerns = None

    top_service = stats["top_methods"][0][0] if stats["top_methods"] else "N/A"
    return {
        "executive_summary": f"Athena-AI reviewed {stats['total_events']} GCP audit events for this reporting period. The calculated cloud risk rating is {stats['risk_rating']} based on IAM, network, privileged, failed-authentication, and destructive activity patterns. The most frequent observed method is {top_service}.",
        "trend_summary": "Trend analysis uses current-period and previous-period comparisons where available in the report cards. Increased IAM, network, failed authentication, or destructive operations should be treated as higher-priority even if the base GCP severity is NOTICE.",
        "key_findings": [
            f"IAM change events: {stats['sections']['iam_changes']['count']}",
            f"Service account activity events: {stats['sections']['service_account_activity']['count']}",
            f"Network/firewall change events: {stats['sections']['network_firewall_changes']['count']}",
            f"Privileged operation events: {stats['sections']['privileged_operations']['count']}",
            f"Destructive/removal activity events: {stats['sections']['destructive_activity']['count']}",
        ],
        "threat_landscape": "The key cloud risk areas are IAM policy manipulation, service account misuse, firewall or routing exposure, Cloud SQL configuration drift, GKE privilege changes, and destructive API operations.",
        "critical_concerns": concerns,
        "recommendations": [r["recommendation"] for r in get_gcp_recommendations(stats)[:5]],
        "positive_observations": ["No critical cloud risk indicators were calculated from the available aggregations."] if stats["risk_rating"] == "Low" else None,
        "overall_risk_rating": stats["risk_rating"],
    }


def get_ai_gcp_summary(stats, report_type, time_from, time_to):
    if not LLM_ENABLED:
        log("LLM disabled; using fallback Athena AI analysis")
        return fallback_ai_analysis(stats)
    if not LLM_API_KEY:
        log("LLM_API_KEY is not set; using fallback Athena AI analysis")
        return fallback_ai_analysis(stats)
    try:
        import requests
        prompt = f"""Senior cloud security analyst for Athena SOC. Generate a {report_type} Google Cloud Platform security report for {time_from} to {time_to}.

METRICS:
Total GCP events: {stats['total_events']}
Risk rating: {stats['risk_rating']} / score {stats['risk_score']}
Severity: {stats['by_severity']}
Projects: {stats['by_project']}
Services: {stats['by_service']}
Resource types: {stats['by_resource_type']}
Top principals: {stats['top_principals'][:8]}
Top methods: {stats['top_methods'][:10]}

GCP SECURITY SECTIONS:
IAM changes: {stats['sections']['iam_changes']['count']}, methods={stats['sections']['iam_changes']['methods'][:5]}
Service account activity: {stats['sections']['service_account_activity']['count']}, principals={stats['sections']['service_account_activity']['principals'][:5]}
Compute events: {stats['sections']['compute_events']['count']}, methods={stats['sections']['compute_events']['methods'][:5]}
GKE events: {stats['sections']['gke_events']['count']}, methods={stats['sections']['gke_events']['methods'][:5]}
Cloud SQL events: {stats['sections']['cloudsql_events']['count']}, databases={stats['sections']['cloudsql_events']['databases'][:5]}
Network/firewall changes: {stats['sections']['network_firewall_changes']['count']}, methods={stats['sections']['network_firewall_changes']['methods'][:5]}
Storage events: {stats['sections']['storage_events']['count']}, methods={stats['sections']['storage_events']['methods'][:5]}
Failed authentication/denied events: {stats['sections']['failed_auth_events']['count']}, methods={stats['sections']['failed_auth_events']['methods'][:5]}
Privileged operations: {stats['sections']['privileged_operations']['count']}, methods={stats['sections']['privileged_operations']['methods'][:8]}
Destructive activity: {stats['sections']['destructive_activity']['count']}, methods={stats['sections']['destructive_activity']['methods'][:8]}

Return ONLY valid JSON:
{{
  "executive_summary": "2-3 short paragraphs with specific numbers and risk interpretation",
  "trend_summary": "Trend and priority analysis",
  "key_findings": ["3-5 findings with numbers"],
  "threat_landscape": "GCP cloud threat/risk pattern summary",
  "critical_concerns": ["Immediate items"] or null,
  "recommendations": ["3-5 actionable GCP hardening recommendations"],
  "positive_observations": ["Positive observations"] or null,
  "overall_risk_rating": "Low/Medium/High/Critical"
}}
"""
        payload = {
            "model": LLM_MODEL,
            "messages": [
                {"role": "system", "content": "You are a senior cloud security analyst. Return only valid JSON. Do not hallucinate. If data is unavailable, say unavailable."},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.3,
            "max_tokens": 4096,
            "response_format": {"type": "json_object"},
        }
        log(f"Calling LLM at {LLM_CHAT_URL} for GCP Athena AI analysis...")
        response = requests.post(LLM_CHAT_URL, headers=build_llm_headers(), json=payload, timeout=(10, 180))
        if response.status_code == 200:
            result = response.json()
            choice = result["choices"][0]
            parsed = _parse_llm_json(choice["message"].get("content", ""), choice.get("finish_reason"))
            return parsed if parsed else fallback_ai_analysis(stats)
        log(f"LLM API error: {response.status_code} - {response.text}; using fallback Athena AI analysis")
        return fallback_ai_analysis(stats)
    except Exception as e:
        log(f"Error getting Athena AI GCP analysis: {e}; using fallback")
        return fallback_ai_analysis(stats)


def format_comparison_html(comparison_key, stats, colors):
    if not stats.get("comparisons") or comparison_key not in stats["comparisons"]:
        return '<div style="color:' + colors['text_light'] + ';font-size:11px;margin-bottom:8px;visibility:hidden;height:14px;">&nbsp;</div>'
    comp = stats["comparisons"][comparison_key]
    change_type = comp.get("change_type", "no change")
    change_pct = comp.get("change_pct", 0)
    if change_type == "decrease":
        color, arrow = colors["success"], "↓"
    elif change_type == "increase":
        color, arrow = colors["danger"], "↑"
    else:
        color, arrow = colors["text_light"], "→"
    return f'<div style="color:{color};font-size:11px;margin-bottom:8px;font-weight:500;">{arrow} {change_pct:.1f}% vs previous period</div>'


def _risk_color(risk):
    return {"Critical": "#b91c1c", "High": "#fb8c00", "Medium": "#facc15", "Low": "#22c55e"}.get(str(risk).capitalize(), "#6b7280")


def _section_title(name):
    return {
        "iam_changes": "IAM Changes",
        "service_account_activity": "Service Account Activity",
        "compute_events": "Compute Engine Events",
        "gke_events": "GKE Events",
        "cloudsql_events": "Cloud SQL Events",
        "network_firewall_changes": "Firewall & Network Changes",
        "storage_events": "Cloud Storage Activity",
        "failed_auth_events": "Failed / Denied Authentication Events",
        "privileged_operations": "Privileged Operations",
        "destructive_activity": "Destructive / Removal Activity",
    }.get(name, name.replace("_", " ").title())


def build_ai_section(ai_analysis, colors):
    risk = str(ai_analysis.get("overall_risk_rating", "")).capitalize()
    risk_color = _risk_color(risk)
    ai_section = f"""
        <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f0f9ff;border:1px solid #c7d2fe;border-radius:6px;margin:24px 0;">
        <tr>
            <td style="background:#0d47a1;padding:12px 20px;border-top-left-radius:6px;border-top-right-radius:6px;">
            <h2 style="margin:0;color:#fff;font-size:16px;font-weight:600;">Athena AI: GCP Security Analysis</h2>
            </td>
        </tr>
        <tr><td style="padding:20px;color:#1e293b;font-size:14px;line-height:1.6;">
    """
    if risk:
        ai_section += f"""
            <div style='margin-top:6px;margin-bottom:24px;'>
                <span style='background:{risk_color};color:#fff;padding:4px 10px;border-radius:12px;font-size:13px;font-weight:600;'>Overall Risk Rating: {html.escape(risk)}</span>
            </div>
        """
    ai_section += f"""
        <div style="margin-bottom:16px;"><strong>Executive Summary:</strong><p style="margin:4px 0;">{html.escape(ai_analysis.get('executive_summary', 'No executive summary available.'))}</p></div>
    """
    if ai_analysis.get("trend_summary"):
        ai_section += f"""
        <div style='margin-bottom:16px;background:#fefce8;padding:12px;border-radius:4px;border-left:4px solid #ca8a04;'>
            <strong style='color:#854d0e;'>Trend Summary:</strong><p style='margin:6px 0;color:#1e293b;'>{html.escape(ai_analysis.get('trend_summary', ''))}</p>
        </div>"""
    if ai_analysis.get("key_findings"):
        items = ''.join([f"<li style='margin:4px 0;'>{html.escape(str(x))}</li>" for x in ai_analysis["key_findings"]])
        ai_section += f"<div style='margin-bottom:16px;'><strong>Key Findings:</strong><ul style='margin:6px 0;padding-left:20px;'>{items}</ul></div>"
    if ai_analysis.get("threat_landscape"):
        ai_section += f"""
        <div style='margin-bottom:16px;background:#eff6ff;padding:12px;border-radius:4px;border-left:4px solid #2563eb;'>
            <strong style='color:#1e40af;'>Threat Landscape:</strong><p style='margin:6px 0;color:#1e293b;'>{html.escape(ai_analysis.get('threat_landscape', ''))}</p>
        </div>"""
    if ai_analysis.get("critical_concerns"):
        items = ''.join([f"<li style='margin:4px 0;color:#dc2626;'><strong>{html.escape(str(x))}</strong></li>" for x in ai_analysis["critical_concerns"]])
        ai_section += f"<div style='margin-bottom:16px;background:#fef2f2;padding:12px;border-radius:4px;border-left:4px solid #dc2626;'><strong style='color:#dc2626;'>Critical Concerns:</strong><ul style='margin:6px 0;padding-left:20px;'>{items}</ul></div>"
    if ai_analysis.get("recommendations"):
        items = ''.join([f"<li style='margin:4px 0;'>{html.escape(str(x))}</li>" for x in ai_analysis["recommendations"]])
        ai_section += f"<div style='margin-bottom:16px;'><strong>Recommendations:</strong><ol style='margin:6px 0;padding-left:20px;'>{items}</ol></div>"
    if ai_analysis.get("positive_observations"):
        items = ''.join([f"<li style='margin:4px 0;color:#166534;'>{html.escape(str(x))}</li>" for x in ai_analysis["positive_observations"]])
        ai_section += f"<div style='margin-bottom:16px;background:#f0fdf4;padding:12px;border-radius:4px;border-left:4px solid #22c55e;'><strong style='color:#16a34a;'>Positive Observations:</strong><ul style='margin:6px 0;padding-left:20px;'>{items}</ul></div>"
    ai_section += "</td></tr></table>"
    return ai_section


def build_section_rows(stats, colors, time_from, time_to):
    rows = ""
    order = ["iam_changes", "service_account_activity", "compute_events", "gke_events", "cloudsql_events", "network_firewall_changes", "storage_events", "failed_auth_events", "privileged_operations", "destructive_activity"]
    for i, key in enumerate(order, 1):
        sec = stats["sections"][key]
        method_text = ", ".join([f"{m} ({c})" for m, c in sec.get("methods", [])[:3]]) or "No method data"
        principal_text = ", ".join([f"{p} ({c})" for p, c in sec.get("principals", [])[:2]]) or "N/A"
        title = _section_title(key)
        section_url = build_dashboard_url(time_from, time_to)
        if sec["methods"]:
            section_url = build_dashboard_url(time_from, time_to, [{"type": "phrase", "field": "data.gcp.protoPayload.methodName", "value": sec["methods"][0][0]}])
        count_color = colors["danger"] if key in ["iam_changes", "network_firewall_changes", "failed_auth_events", "destructive_activity"] and sec["count"] > 0 else colors["primary"]
        rows += f"""
        <tr style="background:{'#fafafa' if i % 2 == 0 else '#fff'};">
            <td style="padding:14px 16px;border-bottom:1px solid {colors['border']};font-size:14px;color:{colors['text']};font-weight:600;">{i}</td>
            <td style="padding:14px 16px;border-bottom:1px solid {colors['border']};"><a href="{section_url}" style="color:{colors['primary']};text-decoration:none;font-weight:600;font-size:14px;">{html.escape(title)}</a></td>
            <td style="padding:14px 16px;border-bottom:1px solid {colors['border']};text-align:right;"><span style="background:{count_color};color:#fff;padding:5px 10px;border-radius:4px;font-weight:700;font-size:13px;display:inline-block;min-width:40px;text-align:center;">{sec['count']}</span></td>
            <td style="padding:14px 16px;border-bottom:1px solid {colors['border']};font-size:12px;color:{colors['text']};line-height:1.5;">{html.escape(method_text)}</td>
            <td style="padding:14px 16px;border-bottom:1px solid {colors['border']};font-size:12px;color:{colors['text_light']};line-height:1.5;">{html.escape(principal_text)}</td>
        </tr>"""
    return rows


def build_simple_table_rows(items, colors, field, time_from, time_to):
    rows = ""
    for i, (name, count) in enumerate(items[:10], 1):
        url = build_dashboard_url(time_from, time_to, [{"type": "phrase", "field": field, "value": name}]) if name != "UNKNOWN" else build_dashboard_url(time_from, time_to)
        rows += f"""
        <tr style="background:{'#fafafa' if i % 2 == 0 else '#fff'};">
            <td style="padding:12px 16px;border-bottom:1px solid {colors['border']};font-weight:600;color:{colors['text']};">{i}</td>
            <td style="padding:12px 16px;border-bottom:1px solid {colors['border']};"><a href="{url}" style="color:{colors['primary']};text-decoration:none;font-weight:500;">{html.escape(str(name))}</a></td>
            <td style="padding:12px 16px;border-bottom:1px solid {colors['border']};text-align:right;font-weight:700;color:{colors['text']};">{count}</td>
        </tr>"""
    return rows


def build_recommendation_rows(recommendations, colors):
    rows = ""
    for i, rec in enumerate(recommendations, 1):
        pr = rec["priority"]
        pr_color = colors["danger"] if pr == "High" else colors["warning"] if pr == "Medium" else colors["success"]
        rows += f"""
        <tr style="background:{'#fafafa' if i % 2 == 0 else '#fff'};">
            <td style="padding:12px 16px;border-bottom:1px solid {colors['border']};font-size:13px;color:{colors['text']};font-weight:600;">{html.escape(rec['area'])}</td>
            <td style="padding:12px 16px;border-bottom:1px solid {colors['border']};text-align:center;"><span style="background:{pr_color};color:#fff;padding:4px 10px;border-radius:4px;font-size:12px;font-weight:600;">{html.escape(pr)}</span></td>
            <td style="padding:12px 16px;border-bottom:1px solid {colors['border']};font-size:13px;color:{colors['text']};line-height:1.5;">{html.escape(rec['recommendation'])}</td>
            <td style="padding:12px 16px;border-bottom:1px solid {colors['border']};font-size:13px;color:{colors['text_light']};line-height:1.5;">{html.escape(rec['benefit'])}</td>
        </tr>"""
    return rows


def build_html_report(report_type, time_from, time_to, stats, ai_analysis):
    from_date = datetime.fromisoformat(time_from.replace('Z', '+00:00')).strftime('%B %d, %Y')
    to_date = datetime.fromisoformat(time_to.replace('Z', '+00:00')).strftime('%B %d, %Y')
    colors = {
        "primary": "#1e40af", "secondary": "#64748b", "success": "#059669", "warning": "#d97706",
        "danger": "#dc2626", "info": "#0284c7", "light": "#f8fafc", "dark": "#1e293b",
        "border": "#e2e8f0", "text": "#374151", "text_light": "#6b7280"
    }
    all_events_url = build_dashboard_url(time_from, time_to)
    iam_url = build_dashboard_url(time_from, time_to, [{"type": "phrase", "field": "data.gcp.protoPayload.methodName", "value": "setIamPolicy"}])
    network_url = build_dashboard_url(time_from, time_to)
    privileged_url = build_dashboard_url(time_from, time_to)

    total_comparison_html = format_comparison_html('total_events', stats, colors)
    iam_comparison_html = format_comparison_html('iam_changes', stats, colors)
    network_comparison_html = format_comparison_html('network_firewall_changes', stats, colors)
    privileged_comparison_html = format_comparison_html('privileged_operations', stats, colors)

    ai_section = build_ai_section(ai_analysis, colors)
    section_rows = build_section_rows(stats, colors, time_from, time_to)
    principal_rows = build_simple_table_rows(stats["top_principals"], colors, "data.gcp.protoPayload.authenticationInfo.principalEmail", time_from, time_to)
    method_rows = build_simple_table_rows(stats["top_methods"], colors, "data.gcp.protoPayload.methodName", time_from, time_to)
    service_rows = build_simple_table_rows(list(stats["by_service"].items()), colors, "data.gcp.protoPayload.serviceName", time_from, time_to)
    recommendation_rows = build_recommendation_rows(get_gcp_recommendations(stats), colors)

    html_output = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="X-UA-Compatible" content="IE=edge">
    <!--[if mso]>
    <style type="text/css">
        body, table, td {{font-family: Arial, sans-serif !important;}}
    </style>
    <![endif]-->
</head>
<body style="margin:0;padding:0;font-family:Arial,sans-serif;background:{colors['light']};width:100%;">
    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:{colors['light']};margin:0;padding:0;">
        <tr><td align="center" style="padding:0;">
            <div style="background:#0d47a1;color:#fff;padding:12px 18px;font-size:18px;font-weight:700;">
                {ATHENA_NAME} — {report_type.title()} GCP Report
                <div style="font-size:12px;font-weight:400;opacity:0.95;color:#ffffff !important;">Tenant: {html.escape(TENANT_NAME)}</div>
                <div style="font-size:12px;font-weight:400;opacity:0.95;color:#ffffff;margin-top:4px;">📅 {from_date} — {to_date}</div>
            </div>
            <div style="padding:16px 18px;font-family:Arial,sans-serif;line-height:1.5;">
                <p style="margin:0 0 16px 0;">This is an automated GCP security and operations report generated by {ATHENA_NAME}.</p>

                <!-- Quick Stats -->
                <table width="100%" cellpadding="0" cellspacing="0" border="0" style="margin-bottom:32px;"><tr><td style="padding:0;"><table width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
                    <td width="25%" style="padding:8px;vertical-align:top;"><table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#fff;border:1px solid {colors['border']};border-radius:6px;height:160px;table-layout:fixed;"><tr><td style="padding:20px;text-align:center;height:160px;vertical-align:middle;"><div style="font-size:32px;font-weight:700;color:{colors['primary']};margin-bottom:4px;">{stats['total_events']}</div><div style="color:{colors['text_light']};font-size:12px;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:4px;">Total GCP Events</div><div style="min-height:20px;margin-bottom:4px;">{total_comparison_html}</div><a href="{all_events_url}" style="color:{colors['primary']};text-decoration:none;font-size:12px;font-weight:500;">View All →</a></td></tr></table></td>
                    <td width="25%" style="padding:8px;vertical-align:top;"><table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#fef2f2;border:1px solid #fecaca;border-radius:6px;height:160px;table-layout:fixed;"><tr><td style="padding:20px;text-align:center;height:160px;vertical-align:middle;"><div style="font-size:32px;font-weight:700;color:{colors['danger']};margin-bottom:4px;">{stats['sections']['iam_changes']['count']}</div><div style="color:{colors['danger']};font-size:12px;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:4px;">IAM Changes</div><div style="color:{colors['text_light']};font-size:11px;margin-bottom:4px;">Policy and service account changes</div><div style="min-height:20px;margin-bottom:4px;">{iam_comparison_html}</div><a href="{iam_url}" style="color:{colors['danger']};text-decoration:none;font-size:12px;font-weight:500;">View Details →</a></td></tr></table></td>
                    <td width="25%" style="padding:8px;vertical-align:top;"><table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#fff7ed;border:1px solid #fed7aa;border-radius:6px;height:160px;table-layout:fixed;"><tr><td style="padding:20px;text-align:center;height:160px;vertical-align:middle;"><div style="font-size:32px;font-weight:700;color:{colors['warning']};margin-bottom:4px;">{stats['sections']['network_firewall_changes']['count']}</div><div style="color:{colors['warning']};font-size:12px;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:4px;">Network Changes</div><div style="color:{colors['text_light']};font-size:11px;margin-bottom:4px;">Firewall, route, subnet activity</div><div style="min-height:20px;margin-bottom:4px;">{network_comparison_html}</div><a href="{network_url}" style="color:{colors['warning']};text-decoration:none;font-size:12px;font-weight:500;">View Details →</a></td></tr></table></td>
                    <td width="25%" style="padding:8px;vertical-align:top;"><table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#fff;border:1px solid {colors['border']};border-radius:6px;height:160px;table-layout:fixed;"><tr><td style="padding:20px;text-align:center;height:160px;vertical-align:middle;"><div style="font-size:32px;font-weight:700;color:{colors['info']};margin-bottom:4px;">{stats['sections']['privileged_operations']['count']}</div><div style="color:{colors['text_light']};font-size:12px;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:4px;">Privileged Ops</div><div style="color:{colors['text_light']};font-size:11px;margin-bottom:4px;">Insert, update, patch, delete, remove</div><div style="min-height:20px;margin-bottom:4px;">{privileged_comparison_html}</div><a href="{privileged_url}" style="color:{colors['info']};text-decoration:none;font-size:12px;font-weight:500;">View Details →</a></td></tr></table></td>
                </tr></table></td></tr></table>

                {ai_section}

                <!-- GCP Security Coverage -->
                <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#fff;border:1px solid {colors['border']};border-radius:6px;margin:24px 0;"><tr><td style="padding:24px;">
                    <h3 style="margin:0 0 16px 0;color:{colors['dark']};font-size:18px;font-weight:600;border-bottom:2px solid {colors['border']};padding-bottom:8px;">GCP Security Coverage</h3>
                    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;"><thead><tr style="background:{colors['light']};"><th style="padding:12px 16px;text-align:left;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};width:60px;">#</th><th style="padding:12px 16px;text-align:left;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};">Section</th><th style="padding:12px 16px;text-align:right;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};width:90px;">Count</th><th style="padding:12px 16px;text-align:left;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};">Top Methods</th><th style="padding:12px 16px;text-align:left;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};">Top Principals</th></tr></thead><tbody>{section_rows}</tbody></table>
                </td></tr></table>

                <!-- GCP Configuration Recommendations -->
                <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#fff;border:1px solid {colors['border']};border-radius:6px;margin:24px 0;"><tr><td style="padding:24px;">
                    <h3 style="margin:0 0 16px 0;color:{colors['dark']};font-size:18px;font-weight:600;border-bottom:2px solid {colors['border']};padding-bottom:8px;">GCP Configuration Improvement Recommendations</h3>
                    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;"><thead><tr style="background:{colors['light']};"><th style="padding:12px 16px;text-align:left;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};width:150px;">Area</th><th style="padding:12px 16px;text-align:center;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};width:90px;">Priority</th><th style="padding:12px 16px;text-align:left;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};">Recommendation</th><th style="padding:12px 16px;text-align:left;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};">Benefit</th></tr></thead><tbody>{recommendation_rows}</tbody></table>
                </td></tr></table>

                <!-- Top Principals -->
                <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#fff;border:1px solid {colors['border']};border-radius:6px;margin:24px 0;"><tr><td style="padding:24px;">
                    <h3 style="margin:0 0 16px 0;color:{colors['dark']};font-size:18px;font-weight:600;border-bottom:2px solid {colors['border']};padding-bottom:8px;">Top GCP Principals</h3>
                    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;"><thead><tr style="background:{colors['light']};"><th style="padding:12px 16px;text-align:left;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};width:60px;">#</th><th style="padding:12px 16px;text-align:left;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};">Principal</th><th style="padding:12px 16px;text-align:right;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};width:120px;">Events</th></tr></thead><tbody>{principal_rows}</tbody></table>
                </td></tr></table>

                <!-- Top Methods and Services -->
                <table width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#fff;border:1px solid {colors['border']};border-radius:6px;margin:24px 0;"><tr><td style="padding:24px;">
                    <h3 style="margin:0 0 16px 0;color:{colors['dark']};font-size:18px;font-weight:600;border-bottom:2px solid {colors['border']};padding-bottom:8px;">Most Triggered GCP Methods</h3>
                    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;"><thead><tr style="background:{colors['light']};"><th style="padding:12px 16px;text-align:left;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};width:60px;">#</th><th style="padding:12px 16px;text-align:left;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};">Method</th><th style="padding:12px 16px;text-align:right;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};width:120px;">Events</th></tr></thead><tbody>{method_rows}</tbody></table>
                    <h3 style="margin:24px 0 16px 0;color:{colors['dark']};font-size:18px;font-weight:600;border-bottom:2px solid {colors['border']};padding-bottom:8px;">Top GCP Services</h3>
                    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;"><thead><tr style="background:{colors['light']};"><th style="padding:12px 16px;text-align:left;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};width:60px;">#</th><th style="padding:12px 16px;text-align:left;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};">Service</th><th style="padding:12px 16px;text-align:right;font-size:12px;color:{colors['text_light']};text-transform:uppercase;letter-spacing:0.5px;border-bottom:1px solid {colors['border']};width:120px;">Events</th></tr></thead><tbody>{service_rows}</tbody></table>
                </td></tr></table>
            </div>
            <div style="background:#f3f4f6;color:#333;padding:12px 18px;font-size:12px;">
                <p style="margin:2px 0 6px 0;"><strong>Athena Security Group</strong></p>
                <p style="margin:2px 0;">🌐 <a href="{ATHENA_WEBSITE}" style="color:#0d47a1;text-decoration:none;">Website</a> &nbsp;|&nbsp; 📄 <a href="{ATHENA_DOCS}" style="color:#0d47a1;text-decoration:none;">Docs</a> &nbsp;|&nbsp; 📧 <a href="mailto:{ATHENA_SUPPORT}" style="color:#0d47a1;text-decoration:none;">{ATHENA_SUPPORT}</a></p>
                <p style="margin:10px 0 0 0;">This automated {report_type} GCP report was generated on {datetime.now(timezone.utc).strftime('%B %d, %Y at %I:%M %p UTC')}. Do not reply to this email.</p>
            </div>
        </td></tr>
    </table>
</body>
</html>
"""
    return html_output


def build_plain_report(report_type, time_from, time_to, stats, ai_analysis):
    from_date = datetime.fromisoformat(time_from.replace('Z', '+00:00')).strftime('%B %d, %Y')
    to_date = datetime.fromisoformat(time_to.replace('Z', '+00:00')).strftime('%B %d, %Y')
    lines = []
    lines.append("=" * 80)
    lines.append(f"{ATHENA_NAME} - {report_type.upper()} GCP REPORT")
    lines.append("=" * 80)
    lines.append(f"Tenant: {TENANT_NAME}")
    lines.append(f"Period: {from_date} — {to_date}")
    lines.append("")
    lines.append("GCP EVENT SUMMARY")
    lines.append("-" * 80)
    lines.append(f"Total GCP Events: {stats['total_events']}")
    lines.append(f"Risk Rating: {stats['risk_rating']} (Score: {stats['risk_score']})")
    lines.append(f"IAM Changes: {stats['sections']['iam_changes']['count']}")
    lines.append(f"Service Account Activity: {stats['sections']['service_account_activity']['count']}")
    lines.append(f"Compute Engine Events: {stats['sections']['compute_events']['count']}")
    lines.append(f"GKE Events: {stats['sections']['gke_events']['count']}")
    lines.append(f"Cloud SQL Events: {stats['sections']['cloudsql_events']['count']}")
    lines.append(f"Firewall & Network Changes: {stats['sections']['network_firewall_changes']['count']}")
    lines.append(f"Storage Events: {stats['sections']['storage_events']['count']}")
    lines.append(f"Failed / Denied Auth Events: {stats['sections']['failed_auth_events']['count']}")
    lines.append(f"Privileged Operations: {stats['sections']['privileged_operations']['count']}")
    lines.append(f"Destructive / Removal Activity: {stats['sections']['destructive_activity']['count']}")
    lines.append("")
    lines.append("ATHENA AI: GCP SECURITY ANALYSIS")
    lines.append("-" * 80)
    lines.append(ai_analysis.get("executive_summary", "No executive summary available."))
    lines.append(f"Overall Risk Rating: {ai_analysis.get('overall_risk_rating', 'N/A')}")
    if ai_analysis.get("key_findings"):
        lines.append("Key Findings:")
        for i, finding in enumerate(ai_analysis["key_findings"], 1):
            lines.append(f"  {i}. {finding}")
    if ai_analysis.get("critical_concerns"):
        lines.append("Critical Concerns:")
        for concern in ai_analysis["critical_concerns"]:
            lines.append(f"  - {concern}")
    if ai_analysis.get("recommendations"):
        lines.append("AI Recommendations:")
        for i, rec in enumerate(ai_analysis["recommendations"], 1):
            lines.append(f"  {i}. {rec}")
    lines.append("")
    lines.append("GCP CONFIGURATION IMPROVEMENT RECOMMENDATIONS")
    lines.append("-" * 80)
    for i, rec in enumerate(get_gcp_recommendations(stats), 1):
        lines.append(f"{i}. [{rec['priority']}] {rec['area']}: {rec['recommendation']} Benefit: {rec['benefit']}")
    lines.append("")
    lines.append("TOP GCP PRINCIPALS")
    lines.append("-" * 80)
    for i, (principal, count) in enumerate(stats["top_principals"][:10], 1):
        lines.append(f"{i:2}. {principal}: {count}")
    lines.append("")
    lines.append("MOST TRIGGERED GCP METHODS")
    lines.append("-" * 80)
    for i, (method, count) in enumerate(stats["top_methods"][:10], 1):
        lines.append(f"{i:2}. {method}: {count}")
    lines.append("")
    lines.append("=" * 80)
    lines.append(f"{ATHENA_NAME}")
    lines.append(f"Website: {ATHENA_WEBSITE}")
    lines.append(f"Support: {ATHENA_SUPPORT}")
    lines.append(f"This automated {report_type} GCP report was generated on {datetime.now(timezone.utc).strftime('%B %d, %Y at %I:%M %p UTC')}")
    lines.append("Do not reply to this email.")
    lines.append("=" * 80)
    return "\n".join(lines)


def send_email(recipients, subject, plain_body, html_body) -> bool:
    try:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["To"] = ", ".join(recipients)
        msg["From"] = formataddr((f"{ATHENA_NAME} Reports", SMTP_FROM))
        msg.set_content(plain_body)
        msg.add_alternative(html_body, subtype="html")
        if SMTP_USE_SSL:
            server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=30)
        else:
            server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30)
        server.ehlo()
        if SMTP_USE_TLS and not SMTP_USE_SSL:
            server.starttls()
            server.ehlo()
        if SMTP_USERNAME and SMTP_PASSWORD:
            server.login(SMTP_USERNAME, SMTP_PASSWORD)
        server.send_message(msg)
        server.quit()
        log(f"GCP report sent successfully to {recipients}")
        return True
    except Exception as e:
        log(f"Error sending GCP report email: {e}")
        return False


def add_comparisons(stats, prev_stats):
    comparisons = {
        "total_events": {"current": stats["total_events"], "previous": prev_stats.get("total_events", 0)},
        "iam_changes": {"current": stats["sections"]["iam_changes"]["count"], "previous": prev_stats.get("sections", {}).get("iam_changes", {}).get("count", 0)},
        "network_firewall_changes": {"current": stats["sections"]["network_firewall_changes"]["count"], "previous": prev_stats.get("sections", {}).get("network_firewall_changes", {}).get("count", 0)},
        "privileged_operations": {"current": stats["sections"]["privileged_operations"]["count"], "previous": prev_stats.get("sections", {}).get("privileged_operations", {}).get("count", 0)},
    }
    for key, val in comparisons.items():
        pct, change_type = calculate_percentage_change(val["current"], val["previous"])
        val["change_pct"] = pct
        val["change_type"] = change_type
    stats["comparisons"] = comparisons
    return stats


def generate_report(report_type, time_from, time_to, recipients):
    log(f"Generating {report_type} GCP report from {time_from} to {time_to}")
    aggs = query_gcp_data(time_from, time_to)
    if not aggs:
        log("No GCP data found for the specified time range")
        return False
    stats = analyze_gcp(aggs)
    if stats["total_events"] == 0:
        log("No GCP events found for the specified time range")
        return False
    prev_time_from, prev_time_to = calculate_previous_period(time_from, time_to, report_type)
    prev_aggs = query_gcp_data(prev_time_from, prev_time_to)
    prev_stats = analyze_gcp(prev_aggs) if prev_aggs else {"total_events": 0, "sections": {}}
    stats = add_comparisons(stats, prev_stats)
    stats["previous_period"] = {"from": prev_time_from, "to": prev_time_to}
    ai_analysis = get_ai_gcp_summary(stats, report_type, time_from, time_to)
    subject_date = datetime.fromisoformat(time_from.replace('Z', '+00:00')).strftime('%b %d, %Y')
    subject = f"[{TENANT_NAME}] Athena SOC {report_type.title()} GCP Report - {subject_date}"
    html_body = build_html_report(report_type, time_from, time_to, stats, ai_analysis)
    plain_body = build_plain_report(report_type, time_from, time_to, stats, ai_analysis)
    return send_email(recipients, subject, plain_body, html_body)


def main(args):
    if not REPORT_GCP_ENABLED:
        log("REPORT_GCP_ENABLED=false; skipping GCP report")
        return
    log("# Starting GCP report generation")
    if len(args) < 2:
        log("Usage: reports_gcp.py <daily|weekly|monthly|custom> [recipients] [start_time] [end_time]")
        return
    report_type = args[1].lower()
    now = datetime.now(timezone.utc)
    recipients = SMTP_RECIPIENT
    if report_type == "daily":
        time_to = now.isoformat().replace("+00:00", "Z")
        time_from = (now - timedelta(days=1)).isoformat().replace("+00:00", "Z")
    elif report_type == "weekly":
        time_to = now.isoformat().replace("+00:00", "Z")
        time_from = (now - timedelta(days=7)).isoformat().replace("+00:00", "Z")
    elif report_type == "monthly":
        time_to = now.isoformat().replace("+00:00", "Z")
        time_from = (now - timedelta(days=30)).isoformat().replace("+00:00", "Z")
    elif report_type == "custom":
        if len(args) < 5:
            log("Custom report requires: reports_gcp.py custom <recipients_optional_ignored> <start_time> <end_time>")
            return
        time_from = args[3]
        time_to = args[4]
    else:
        log(f"Unknown report type: {report_type}")
        return
    log(f"Generating {report_type} GCP report from {time_from} to {time_to}")
    log(f"Recipients: {recipients}")
    try:
        generate_report(report_type, time_from, time_to, recipients)
        log("GCP report generation completed successfully")
    except Exception as e:
        log(f"Error generating GCP report: {e}")
        import traceback
        log(traceback.format_exc())


if __name__ == "__main__":
    try:
        main(sys.argv)
    except Exception as e:
        log(f"Unhandled exception: {e}")
        import traceback
        log(traceback.format_exc())
        raise
