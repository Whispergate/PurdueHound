// Shortest attack paths from every host you marked owned (--owned) to a process
// asset. Each asset is actuated by the PLC or HMI that holds a Purdue_Controls
// edge to it, so reaching the asset means reaching the process. Only traversable
// Purdue edges carry the path; read access alone is deliberately left out so the
// results stay about manipulation, not reconnaissance.
//
// OPTIONAL MATCH instead of MATCH: this BloodHound Cypher engine returns a
// "resource not found" error for any query with zero rows, and on a dataset
// without owned hosts or process assets this query legitimately matches
// nothing. The optional form returns one row with a null path instead.
// ORDER BY length(p) restores the shortest-first ordering the old
// allShortestPaths() gave, which newer Cypher grammars no longer accept.
OPTIONAL MATCH p = (src)-[:Purdue_CanReach|Purdue_CanWrite|Purdue_CanProgram|
      Purdue_CanOperate|Purdue_CanReset|Purdue_CanBridge*1..8]->(asset:Purdue_ProcessAsset)
WHERE coalesce(src.owned, false) = true
RETURN p
ORDER BY length(p)
LIMIT 50
