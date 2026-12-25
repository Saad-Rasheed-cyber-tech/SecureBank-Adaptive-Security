"""Download UCI PhiUSIIL and save only raw URL + label columns for training.

Run: python ml/download_uci_dataset.py
Requires internet access and `pip install ucimlrepo`.
"""
from pathlib import Path
import pandas as pd
from ucimlrepo import fetch_ucirepo

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "ml" / "data" / "urls.csv"


def main():
    dataset = fetch_ucirepo(id=967)
    features = dataset.data.features
    targets = dataset.data.targets
    if "URL" not in features.columns:
        raise SystemExit(f"UCI dataset did not return a URL column. Columns: {list(features.columns)}")
    if targets is None or targets.shape[1] < 1:
        raise SystemExit("UCI dataset did not return a label column.")
    frame = pd.DataFrame({"URL": features["URL"].astype(str), "label": targets.iloc[:, 0]})
    frame = frame.dropna().drop_duplicates(subset=["URL"])
    OUT.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(OUT, index=False)
    print(f"Saved {len(frame):,} labelled URLs to {OUT}")
    print("UCI PhiUSIIL labels: 1 = legitimate, 0 = phishing.")
    print("Dataset licence: CC BY 4.0. Cite Prasad & Chandra (2024) when presenting results.")


if __name__ == "__main__":
    main()
