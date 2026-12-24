// PLCs with drawn reachability from IT-side sources: hosts at Purdue level 4 or
// 5 and AD computers, which carry no Purdue level and default to 5 here. Level 4
// traffic to a PLC skips both the site operations and the supervisory layers, so
// every path is either a documented engineering route or a flat network finding.
//
// OPTIONAL MATCH keeps a zero-row result from erroring out (this BloodHound
// Cypher engine returns "resource not found" for empty result sets); the path
// shape is what the Explore canvas draws.
OPTIONAL MATCH p = (src)-[r:Purdue_CanReach]->(plc:Purdue_PLC)
WHERE coalesce(src.purdue_level, 5) >= 4
RETURN p
ORDER BY length(p)
LIMIT 50
