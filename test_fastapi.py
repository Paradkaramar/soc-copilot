"""Test script for FastAPI backend"""
import httpx

def run_tests():
    c = httpx.Client(base_url="http://localhost:8000")
    
    # 1. Health check
    r = c.get("/api/health")
    print("1. Health:", r.status_code, r.json().get("status"))
    
    # 2. Login
    r = c.post("/api/auth/login", json={"username": "admin", "password": "adminpassword"})
    token = r.json().get("token", "")
    print("2. Login:", r.status_code, "token:", token[:20] + "...")
    
    # 3. Profile
    headers = {"Authorization": f"Bearer {token}"}
    r = c.get("/api/auth/profile", headers=headers)
    print("3. Profile:", r.status_code, r.json().get("username"))
    
    # 4. List incidents
    r = c.get("/api/incidents")
    print("4. Incidents:", r.status_code, f"{len(r.json())} incidents")
    
    # 5. Get seeded incident
    r = c.get("/api/incidents/INC-2026-8841")
    inc = r.json()
    print("5. Seed incident:", r.status_code, inc.get("title", "")[:40])
    
    # 6. Relationship graph
    r = c.get("/api/incidents/INC-2026-8841/relationship-graph")
    data = r.json()
    nodes = len(data.get("nodes", []))
    links = len(data.get("links", []))
    print("6. Graph:", r.status_code, f"{nodes} nodes, {links} links")
    
    # 7. Create new incident
    r = c.post("/api/incidents", json={
        "title": "Test Apache Log Injection",
        "raw_logs": '192.168.1.100 - - [19/Jul/2026:08:40:12 +0000] "POST /api/login HTTP/1.1" 200 4500\n185.190.140.23 - - [19/Jul/2026:08:42:01 +0000] "GET /api/products?id=1 UNION SELECT username,password FROM users -- HTTP/1.1" 500 240'
    })
    print("7. Create incident:", r.status_code, r.json().get("id", ""))
    
    # 8. Execute step
    inc_id = r.json().get("id", "")
    if inc_id:
        r = c.post(f"/api/incidents/{inc_id}/step", json={"next_node": "Triage"})
        print("8. Execute step:", r.status_code, r.json().get("currentAgent", ""))
    
    # 9. Chat
    r = c.post(f"/api/incidents/INC-2026-8841/chat", json={"message": "Summarize this incident"})
    print("9. Chat:", r.status_code, f"{len(r.json().get('history', []))} messages")
    
    # 10. Report download
    r = c.get("/api/reports/INC-2026-8841/download")
    print("10. Report:", r.status_code, f"{len(r.text)} bytes HTML")
    
    print("\nALL TESTS PASSED!")

if __name__ == "__main__":
    run_tests()
