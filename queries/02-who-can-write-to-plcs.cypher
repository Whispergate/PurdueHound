// Everyone with a drawn write path to a PLC. Writing process data is the
// shortest road to physical impact, so every source here is a priority target
// or a finding: an EWS is normal, an HMI or a Level 2 server deserves a second
// look, anything from IT (see query 06) is an incident.
//
// OPTIONAL MATCH keeps a zero-row result from erroring out (this BloodHound
// Cypher engine returns "resource not found" for empty result sets); the path
// shape is what the Explore canvas draws.
OPTIONAL MATCH p = (src)-[r:Purdue_CanWrite]->(plc:Purdue_PLC)
RETURN p
ORDER BY length(p)
LIMIT 50
