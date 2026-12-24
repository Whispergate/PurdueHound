// Paths from an engineering workstation into PLC logic, over program and write
// edges. Programming a PLC means replacing the process logic itself, so every
// path here is a full process-control path. A short path through an unexpected
// intermediate host is a conduit violation (compare query 08).
//
// OPTIONAL MATCH keeps a zero-row result from erroring out (this BloodHound
// Cypher engine returns "resource not found" for empty result sets); the path
// shape is what the Explore canvas draws, shortest first.
OPTIONAL MATCH p = (ews:Purdue_EWS)-[:Purdue_CanProgram|Purdue_CanWrite*1..3]->(plc:Purdue_PLC)
RETURN p
ORDER BY length(p)
LIMIT 50
