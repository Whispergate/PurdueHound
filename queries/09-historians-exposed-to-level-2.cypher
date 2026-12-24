// Drawn traffic paths into historians from Purdue level 2 and below. Historians
// sit at level 3 or above and are the archive of everything the process ever
// did; a direct feed from the process floor makes them a staging point between
// IT and the PLCs in both directions. Paths here mean the historian is on the
// attack path, so it belongs in the critical asset list.
//
// OPTIONAL MATCH keeps a zero-row result from erroring out (this BloodHound
// Cypher engine returns "resource not found" for empty result sets); the path
// shape is what the Explore canvas draws.
OPTIONAL MATCH p = (src)-[r:Purdue_CanReach|Purdue_CanWrite|Purdue_CanRead|Purdue_CanProgram|
      Purdue_CanOperate|Purdue_CanReset]->(h:Purdue_Historian)
WHERE coalesce(src.purdue_level, 5) <= 2
RETURN p
ORDER BY length(p)
LIMIT 50
