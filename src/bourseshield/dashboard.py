"""BourseShield SOC dashboard (Streamlit).

Run with::

    streamlit run src/bourseshield/dashboard.py
"""

from __future__ import annotations

import io
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from bourseshield import __version__
from bourseshield.model import AnomalyDetector
from bourseshield.parser import parse_lines
from bourseshield.pipeline import DetectionResult, detect, evaluate, load_events
from bourseshield.pipeline import train as train_detector
from bourseshield.topology import ZONES

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "data"
MODEL_PATH = ROOT / "models" / "anomaly_model.pkl"
SEVERITY_COLORS = {
    "CRITICAL": "#B42318",
    "HIGH": "#E8590C",
    "MEDIUM": "#D9A400",
    "LOW": "#3B82F6",
}
SEVERITY_ORDER = list(SEVERITY_COLORS)

st.set_page_config(page_title="BourseShield SOC", page_icon="🛡️", layout="wide")


# ----------------------------------------------------------------- loaders
@st.cache_resource(show_spinner="Loading the detection model…")
def get_detector() -> AnomalyDetector:
    if MODEL_PATH.exists():
        try:
            return AnomalyDetector.load(MODEL_PATH)
        except Exception:  # incompatible / stale model: retrain below
            pass
    normal = DATA_DIR / "logs_normal.txt"
    if not normal.exists():
        st.error(
            "No model and no training logs. Run `bourseshield simulate` then `bourseshield train`."
        )
        st.stop()
    detector = train_detector(normal)
    detector.save(MODEL_PATH)
    return detector


@st.cache_data(show_spinner="Analysing logs…")
def analyse_file(path: str) -> DetectionResult:
    return detect(load_events(path), get_detector())


@st.cache_data(show_spinner="Analysing uploaded logs…")
def analyse_upload(content: bytes, labels: bytes | None) -> DetectionResult:
    events = parse_lines(content.decode("utf-8", errors="replace").splitlines())
    if labels is not None:
        tmp = pd.read_csv(io.BytesIO(labels))
        events = events.merge(tmp, on="line_no", how="left").fillna({"label": "normal"})
    return detect(events, get_detector())


# ----------------------------------------------------------------- sidebar
st.sidebar.title("🛡️ BourseShield")
st.sidebar.caption(f"Network anomaly detection · v{__version__}")

sources = {p.name: p for p in sorted(DATA_DIR.glob("*.txt"))}
choice = st.sidebar.radio("Log source", ["Sample dataset", "Upload a file"], horizontal=True)
if choice == "Sample dataset":
    if not sources:
        st.warning("No sample logs in `data/`. Run `bourseshield simulate`.")
        st.stop()
    default = list(sources).index("logs_attacks.txt") if "logs_attacks.txt" in sources else 0
    name = st.sidebar.selectbox("File", list(sources), index=default)
    result = analyse_file(str(sources[name]))
else:
    upload = st.sidebar.file_uploader("Syslog file (.txt / .log)", type=["txt", "log"])
    labels_up = st.sidebar.file_uploader("Optional ground truth (line_no,label)", type=["csv"])
    if upload is None:
        st.info("Upload a Syslog export from SRV-SYSLOG to start the analysis.")
        st.stop()
    result = analyse_upload(upload.getvalue(), labels_up.getvalue() if labels_up else None)

alerts, scored, events = result.alerts, result.scored, result.events
sev_filter = st.sidebar.multiselect("Severities", SEVERITY_ORDER, default=SEVERITY_ORDER)
alerts_view = alerts[alerts["severity"].isin(sev_filter)] if not alerts.empty else alerts

detector = get_detector()
with st.sidebar.expander("Model"):
    st.json(detector.metadata)
with st.sidebar.expander("Network zones"):
    st.dataframe(
        pd.DataFrame(
            [
                {"Zone": z.name, "VLAN": z.vlan, "Subnet": str(z.network), "Security": z.security}
                for z in ZONES
            ]
        ),
        hide_index=True,
    )

# -------------------------------------------------------------------- KPIs
st.title("Security Operations Center — Stock Exchange network")
period = ""
if events["timestamp"].notna().any():
    period = (
        f"{events['timestamp'].min():%Y-%m-%d %H:%M} → {events['timestamp'].max():%Y-%m-%d %H:%M}"
    )
st.caption(f"Syslog collected by SRV-SYSLOG · {period}")

k = st.columns(5)
k[0].metric("Log lines", f"{len(events):,}")
k[1].metric("Analysed windows", f"{len(scored):,}")
k[2].metric("Alerts", len(alerts))
k[3].metric(
    "Critical / High",
    int(alerts["severity"].isin(["CRITICAL", "HIGH"]).sum()) if not alerts.empty else 0,
)
k[4].metric("Suspicious entities", alerts["entity"].nunique() if not alerts.empty else 0)

tab_overview, tab_alerts, tab_logs, tab_eval = st.tabs(
    ["📈 Overview", "🚨 Alerts", "📜 Log explorer", "🎯 Model evaluation"]
)

# ---------------------------------------------------------------- overview
with tab_overview:
    ev = events[events["timestamp"].notna()].copy()
    if not ev.empty:
        ev["minute"] = ev["timestamp"].dt.floor("1min")
        timeline = ev.groupby(["minute", "event_type"]).size().reset_index(name="events")
        fig = px.area(
            timeline,
            x="minute",
            y="events",
            color="event_type",
            title="Log volume per minute by event type",
        )
        if not alerts_view.empty:
            for _, a in alerts_view[alerts_view["severity"].isin(["CRITICAL", "HIGH"])].iterrows():
                fig.add_vline(
                    x=a["window_start"],
                    line_width=1,
                    line_dash="dot",
                    line_color=SEVERITY_COLORS[a["severity"]],
                )
        fig.update_layout(legend_title_text="", height=380, margin=dict(t=50, b=10))
        st.plotly_chart(fig, width="stretch")

    c1, c2 = st.columns(2)
    if not alerts_view.empty:
        by_type = alerts_view.groupby(["title", "severity"]).size().reset_index(name="alerts")
        fig = px.bar(
            by_type,
            x="alerts",
            y="title",
            color="severity",
            orientation="h",
            color_discrete_map=SEVERITY_COLORS,
            category_orders={"severity": SEVERITY_ORDER},
            title="Alerts by attack type",
        )
        fig.update_layout(yaxis_title="", height=360)
        c1.plotly_chart(fig, width="stretch")

        top = (
            alerts_view.groupby("entity")
            .agg(alerts=("title", "size"), worst=("severity", "first"))
            .sort_values("alerts", ascending=False)
            .head(10)
            .reset_index()
        )
        fig = px.bar(
            top,
            x="alerts",
            y="entity",
            color="worst",
            orientation="h",
            color_discrete_map=SEVERITY_COLORS,
            category_orders={"worst": SEVERITY_ORDER},
            title="Top suspicious entities",
        )
        fig.update_layout(yaxis={"categoryorder": "total ascending", "title": ""}, height=360)
        c2.plotly_chart(fig, width="stretch")
    else:
        c1.success("No alert for the selected severities.")

    fig = px.scatter(
        scored,
        x="window_start",
        y="anomaly_score",
        size="events",
        color=scored["alert"].map({1: "alert", 0: "normal"}),
        color_discrete_map={"alert": "#B42318", "normal": "#94A3B8"},
        hover_data=["entity", "deny_count", "login_failed", "unique_dst_ips", "profile_score"],
        title="Isolation Forest score per (entity, minute) — above 0 is anomalous",
    )
    fig.add_hline(y=0, line_dash="dash", line_color="#64748B")
    fig.update_layout(legend_title_text="", height=380)
    st.plotly_chart(fig, width="stretch")

# ------------------------------------------------------------------ alerts
with tab_alerts:
    if alerts_view.empty:
        st.success("No alert for the selected severities.")
    else:
        st.dataframe(
            alerts_view,
            hide_index=True,
            width="stretch",
            column_config={
                "window_start": st.column_config.DatetimeColumn("Time", format="YYYY-MM-DD HH:mm"),
                "anomaly_score": st.column_config.NumberColumn("IF score", format="%.4f"),
                "profile_score": st.column_config.NumberColumn("Profile σ", format="%.1f"),
            },
        )
        st.download_button(
            "⬇️ Export alerts (CSV)",
            alerts_view.to_csv(index=False),
            "bourseshield_alerts.csv",
            "text/csv",
        )

        st.subheader("Investigate an alert")
        labels = [
            f"{a.window_start:%H:%M} · {a.severity} · {a.title} · {a.entity}"
            for a in alerts_view.itertuples()
        ]
        idx = st.selectbox("Alert", range(len(labels)), format_func=lambda i: labels[i])
        a = alerts_view.iloc[idx]
        st.markdown(
            f"**{a['title']}** — {a['description']}  \n"
            f"MITRE ATT&CK: `{a['mitre']}` · detected by `{a['detected_by']}`"
        )
        end = a["window_start"] + pd.Timedelta(detector.window)
        in_window = events[(events["timestamp"] >= a["window_start"]) & (events["timestamp"] < end)]
        if str(a["entity"]).startswith("device:"):
            evidence = in_window[in_window["device"] == a["entity"].split(":", 1)[1]]
        else:
            evidence = in_window[in_window["src_ip"] == a["entity"]]
        st.code("\n".join(evidence["raw"].head(200)), language="log")

# ------------------------------------------------------------- log explorer
with tab_logs:
    c1, c2, c3 = st.columns([2, 2, 3])
    types = c1.multiselect("Event type", sorted(events["event_type"].dropna().unique()))
    devices = c2.multiselect("Device", sorted(events["device"].dropna().unique()))
    query = c3.text_input("Search (IP, user, MAC, text…)")
    view = events
    if types:
        view = view[view["event_type"].isin(types)]
    if devices:
        view = view[view["device"].isin(devices)]
    if query:
        view = view[view["raw"].str.contains(query, case=False, regex=False)]
    st.caption(f"{len(view):,} matching lines")
    cols = [
        "timestamp",
        "device",
        "severity",
        "event_type",
        "src_ip",
        "dst_ip",
        "dst_port",
        "user",
        "message",
    ]
    st.dataframe(view[cols].head(5000), hide_index=True, width="stretch")

# --------------------------------------------------------------- evaluation
with tab_eval:
    if not result.has_labels:
        st.info(
            "No ground truth for this source: evaluation needs a `*.labels.csv` file "
            "(generated by `bourseshield simulate`)."
        )
    else:
        report = evaluate(result)
        c = st.columns(4)
        h = report["hybrid"]
        c[0].metric("Precision", f"{h['precision']:.1%}")
        c[1].metric("Recall", f"{h['recall']:.1%}")
        c[2].metric("F1-score", f"{h['f1']:.3f}")
        c[3].metric("False-positive rate", f"{h['false_positive_rate']:.2%}")
        st.caption(
            f"{report['windows']:,} windows, {report['attack_windows']} containing an "
            "attack (window = one entity during one minute)."
        )
        cm = pd.DataFrame(
            [[h["tn"], h["fp"]], [h["fn"], h["tp"]]],
            index=["Actual normal", "Actual attack"],
            columns=["Predicted normal", "Predicted attack"],
        )
        e1, e2 = st.columns(2)
        e1.plotly_chart(
            px.imshow(
                cm,
                text_auto=True,
                color_continuous_scale="Blues",
                title="Confusion matrix (hybrid detection)",
            ),
            width="stretch",
        )
        per = pd.DataFrame(report["per_attack_type"]).T.reset_index(names="attack_type")
        e2.plotly_chart(
            px.bar(
                per,
                x="attack_type",
                y=["ml_recall", "hybrid_recall"],
                barmode="group",
                range_y=[0, 1.05],
                title="Recall per attack type",
            ),
            width="stretch",
        )
        with st.expander("Raw report"):
            st.json(report)
