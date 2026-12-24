// IT-side AD computers observed talking into the OT network (the Purdue_CanBridge
// edges, emitted with --it-bridge). Each bridge is an attacker pivot from a
// compromised domain host straight into process control territory, and every one
// of them should be a firewall rule, not an accident.
//
// OPTIONAL MATCH keeps a zero-row result from erroring out (this BloodHound
// Cypher engine returns "resource not found" for empty result sets); the path
// shape is what the Explore canvas draws.
OPTIONAL MATCH p = (c:Computer)-[r:Purdue_CanBridge]->(ot)
RETURN p
ORDER BY length(p)
LIMIT 50
