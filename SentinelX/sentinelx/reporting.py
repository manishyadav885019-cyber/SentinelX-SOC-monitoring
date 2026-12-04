import csv, io, json

def export_csv(alerts):
    output = io.StringIO()
    fields = ["timestamp","severity","rule_id","title","src_ip","description","mitre_id"]
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for alert in alerts:
        writer.writerow({k: alert.get(k, "") for k in fields})
    return output.getvalue()

def export_json(alerts):
    return json.dumps(alerts, indent=2)
