// Traffic paths whose endpoints sit in different zones: IEC 62443 conduit
// violations. Every Purdue edge that crosses a zone boundary is traffic a
// segment should not have, so each path is either a documented conduit or a
// segmentation gap. Purdue_HostedIn edges are excluded on purpose: they are the
// zone membership wiring, not traffic.
//
// OPTIONAL MATCH keeps a zero-row result from erroring out (this BloodHound
// Cypher engine returns "resource not found" for empty result sets); the path
// shape is what the Explore canvas draws.
OPTIONAL MATCH p = (a)-[r:Purdue_CanReach|Purdue_CanWrite|Purdue_CanProgram|Purdue_CanOperate|
      Purdue_CanReset|Purdue_CanRead|Purdue_CanBridge]->(b)
WHERE a.zone IS NOT NULL
  AND b.zone IS NOT NULL
  AND a.zone <> b.zone
RETURN p
ORDER BY length(p)
LIMIT 50
