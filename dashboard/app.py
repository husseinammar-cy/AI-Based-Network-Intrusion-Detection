from flask import Flask, render_template, jsonify, redirect, url_for
import pandas as pd
import json

from pathlib import Path

app = Flask(__name__)

# ==========================================
# PROJECT PATHS
# ==========================================

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_DIR = BASE_DIR / "data"
RESULTS_DIR = BASE_DIR / "results"

CSV_FILE = DATA_DIR / "live_predictions.csv"
METRICS_FILE = RESULTS_DIR / "research_metrics.json"

FINGERPRINT_FILE = RESULTS_DIR / "behavioral_fingerprints.csv"
SIMILARITY_FILE = RESULTS_DIR / "attack_similarity.csv"


# ==========================================
# LIVE TRAFFIC DATA
# ==========================================

def get_live_data():

    results = []

    counts = {
        "normal": 0,
        "port_scan": 0
    }

    if not CSV_FILE.exists():

        return {
            "results": [],
            "counts": counts,
            "total": 0
        }

    try:

        df = pd.read_csv(CSV_FILE)

        required_columns = [
            "time",
            "source",
            "destination",
            "size",
            "prediction"
        ]

        if not all(column in df.columns for column in required_columns):

            return {
                "results": [],
                "counts": counts,
                "total": 0
            }

        df = df.dropna(subset=["prediction"])

        df["prediction"] = (
            df["prediction"].astype(str).str.strip().str.lower()
        )

        counts["normal"] = int(
            (df["prediction"] == "normal").sum()
        )

        counts["port_scan"] = int(
            (df["prediction"] == "port_scan").sum()
        )

        total = len(df)

        latest = df.tail(30).iloc[::-1]

        for _, row in latest.iterrows():

            results.append({

                "time": str(row["time"]),
                "source": str(row["source"]),
                "destination": str(row["destination"]),
                "size": str(row["size"]),
                "prediction": str(row["prediction"])

            })

        return {
            "results": results,
            "counts": counts,
            "total": total
        }

    except Exception as error:

        print("Live data error:", error)

        return {
            "results": [],
            "counts": counts,
            "total": 0
        }


# ==========================================
# RESEARCH METRICS
# ==========================================

def get_research_metrics():

    if not METRICS_FILE.exists():
        return {}

    try:

        with open(METRICS_FILE, "r", encoding="utf-8") as file:

            return json.load(file)

    except Exception as error:

        print("Research metrics error:", error)

        return {}


# ==========================================
# ATTACK BEHAVIOR FINGERPRINTING
# ==========================================

def get_behavior_data():

    fingerprints = []
    similarities = []

    best_match = None

    # --------------------------------------
    # Load behavioral fingerprints
    # --------------------------------------

    if FINGERPRINT_FILE.exists():

        try:

            df = pd.read_csv(FINGERPRINT_FILE)

            df = df.fillna(0)

            fingerprints = df.to_dict(orient="records")

        except Exception as error:

            print("Fingerprint loading error:", error)

    # --------------------------------------
    # Load attack similarity results
    # --------------------------------------

    if SIMILARITY_FILE.exists():

        try:

            similarity_df = pd.read_csv(SIMILARITY_FILE)

            similarity_df = similarity_df.fillna(0)

            similarities = similarity_df.to_dict(
                orient="records"
            )

            if not similarity_df.empty:

                similarity_df["similarity_score"] = pd.to_numeric(
                    similarity_df["similarity_score"],
                    errors="coerce"
                ).fillna(0)

                best_row = similarity_df.loc[
                    similarity_df["similarity_score"].idxmax()
                ]

                best_match = {

                    "session_1": str(best_row["session_1"]),

                    "session_2": str(best_row["session_2"]),

                    "similarity_score": float(
                        best_row["similarity_score"]
                    )

                }

        except Exception as error:

            print("Similarity loading error:", error)

    # --------------------------------------
    # Attack session count
    # --------------------------------------

    attack_sessions = [

        item for item in fingerprints

        if str(item.get("label", "")).lower() == "port_scan"

    ]

    return {

        "fingerprints": fingerprints,

        "similarities": similarities,

        "best_match": best_match,

        "attack_sessions": attack_sessions,

        "total_sessions": len(fingerprints),

        "total_attack_sessions": len(attack_sessions),

        "total_comparisons": len(similarities)

    }


# ==========================================
# PAGE ROUTES
# ==========================================

@app.route("/")
def index():

    return redirect(url_for("overview"))


# ------------------------------------------
# 1. OVERVIEW
# ------------------------------------------

@app.route("/overview")
def overview():

    return render_template(

        "overview.html",

        title="Overview",

        subtitle="System overview and detection statistics",

        active="overview"

    )


# ------------------------------------------
# 2. LIVE MONITORING
# ------------------------------------------

@app.route("/monitoring")
def monitoring():

    return render_template(

        "monitoring.html",

        title="Live Monitoring",

        subtitle="Real-time network traffic analysis",

        active="monitoring"

    )


# ------------------------------------------
# 3. ATTACK FINGERPRINTING
# ------------------------------------------

@app.route("/fingerprinting")
def fingerprinting():

    return render_template(

        "fingerprinting.html",

        title="Attack Behavior Fingerprinting",

        subtitle="Behavioral profiling and attack session comparison",

        active="fingerprinting"

    )


# ------------------------------------------
# 4. RESEARCH COMPARISON
# ------------------------------------------

@app.route("/research")
def research():

    metrics = get_research_metrics()

    return render_template(

        "research.html",

        title="Research Comparison",

        subtitle="Static vs Dynamic vs Hybrid Analysis",

        active="research",

        metrics=metrics,

        static=metrics.get("Static", {}),

        dynamic=metrics.get("Dynamic", {}),

        hybrid=metrics.get("Hybrid", {})

    )


# ==========================================
# API ROUTES
# ==========================================

# ------------------------------------------
# LIVE TRAFFIC API
# ------------------------------------------

@app.route("/api/live-data")
def api_live_data():

    return jsonify(get_live_data())


# ------------------------------------------
# RESEARCH METRICS API
# ------------------------------------------

@app.route("/api/research-metrics")
def api_research_metrics():

    return jsonify(get_research_metrics())


# ------------------------------------------
# BEHAVIOR FINGERPRINT API
# ------------------------------------------

@app.route("/api/behavior-fingerprints")
def api_behavior_fingerprints():

    return jsonify(get_behavior_data())


# ==========================================
# ERROR HANDLING
# ==========================================

@app.errorhandler(404)
def page_not_found(error):

    return jsonify({

        "error": "Page not found"

    }), 404


@app.errorhandler(500)
def internal_error(error):

    return jsonify({

        "error": "Internal server error"

    }), 500


# ==========================================
# RUN APPLICATION
# ==========================================

if __name__ == "__main__":

    print("=" * 45)
    print("AI-NIDS DASHBOARD")
    print("=" * 45)

    print("Overview:       http://127.0.0.1:5000/overview")
    print("Monitoring:     http://127.0.0.1:5000/monitoring")
    print("Fingerprinting: http://127.0.0.1:5000/fingerprinting")
    print("Research:       http://127.0.0.1:5000/research")

    print("=" * 45)

    app.run(

        host="127.0.0.1",

        port=5000,

        debug=False

    )
