from src.reconstruct import build_markdown_report, reconstruct_timeline


def test_timeline_orders_by_utc_and_classifies_phases():
    events = [
        {"ts":"2026-12-16T14:22:10Z","source":"proxy","host":"gw","user":"svc","src_ip":"10.0.0.5","dst":"198.51.100.88:443","action":"POST /upload","bytes_out":12000000,"detail":"outbound transfer"},
        {"ts":"2026-12-16T14:02:05Z","source":"auth","host":"idp","user":"rpatel","src_ip":"185.220.101.55","dst":"sso","action":"login_success","bytes_out":0,"detail":"new ASN AS205100 after failures"},
    ]
    tl = reconstruct_timeline(events)
    assert [x["phase"] for x in tl] == ["Initial Access", "Exfiltration / Impact"]
    report = build_markdown_report(tl)
    assert "Initial Access" in report
    assert "Exfiltration / Impact" in report
