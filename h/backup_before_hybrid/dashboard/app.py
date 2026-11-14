from flask import Flask, render_template, jsonify
import pandas as pd
from pathlib import Path

app = Flask(__name__)

CSV_FILE = Path("data/live_predictions.csv")


def get_live_data():

    columns = [
        "time",
        "source",
        "destination",
        "size",
        "prediction"
    ]

    if not CSV_FILE.exists():
        return [], {"normal": 0, "port_scan": 0}

    try:
        df = pd.read_csv(CSV_FILE, header=None, names=columns)

        # تجاهل صف العناوين إذا كان موجوداً
        df = df[df["time"] != "time"]

        df["prediction"] = df["prediction"].astype(str)

        counts = {
            "normal": int((df["prediction"] == "normal").sum()),
            "port_scan": int((df["prediction"] == "port_scan").sum())
        }

        records = df.tail(30).iloc[::-1].to_dict("records")

        return records, counts

    except (pd.errors.EmptyDataError, pd.errors.ParserError):
        return [], {"normal": 0, "port_scan": 0}


@app.route("/")
def dashboard():

    results, counts = get_live_data()

    total = sum(counts.values())

    scan_percentage = (
        round(counts["port_scan"] / total * 100, 2)
        if total else 0
    )

    return render_template(
        "index.html",
        results=results,
        counts=counts,
        total=total,
        scan_percentage=scan_percentage
    )


@app.route("/api/live-data")
def live_data():

    results, counts = get_live_data()

    return jsonify({
        "results": results,
        "counts": counts,
        "total": sum(counts.values())
    })


if __name__ == "__main__":
    app.run(debug=False)