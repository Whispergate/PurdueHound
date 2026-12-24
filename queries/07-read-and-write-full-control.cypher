// Sources with a drawn read AND write path to the same device. Read access shows
// the attacker the process state, write access lets them change it, so together
// they make a quiet full-control pair: read, aim, write.
//
// OPTIONAL MATCH keeps a zero-row result from erroring out (this BloodHound
// Cypher engine returns "resource not found" for empty result sets); the path
// shape is what the Explore canvas draws.
OPTIONAL MATCH p = (src)-[:Purdue_CanWrite]->(dst)
WHERE (src)-[:Purdue_CanRead]->(dst)
RETURN p
ORDER BY length(p)
LIMIT 50
