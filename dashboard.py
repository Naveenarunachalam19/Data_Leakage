from flask import Flask, render_template

LOG_FILE = "sdld_audit.log"
app = Flask(__name__)

def read_logs():
    logs = []
    try:
        with open(LOG_FILE, "r") as f:
            for line in f:
                p = line.strip().split(" | ")
                if len(p) == 4:
                    logs.append({
                        "time": p[0],
                        "filename": p[1],
                        "reason": p[2],
                        "decision": p[3]
                    })
    except FileNotFoundError:
        pass
    return logs

@app.route("/")
def dashboard():
    logs = read_logs()
    return render_template(
        "dashboard.html",
        logs=logs,
        total=len(logs),
        allowed=sum(1 for l in logs if l["decision"] == "ALLOWED"),
        blocked=sum(1 for l in logs if l["decision"] == "BLOCKED")
    )

if __name__ == "__main__":
    app.run(debug=True)
