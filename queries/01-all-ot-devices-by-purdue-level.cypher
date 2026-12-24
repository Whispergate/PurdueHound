// Every OT device PurdueHound ingested, drawn on the graph. Level 0 to 2 is
// the process floor, level 3 is site operations, level 4 and 5 are IT. Unknown
// levels sort last, so the least understood devices stand out first.
//
// Returns the nodes themselves (not a count table) so the Explore canvas can
// draw them; click a node for its properties.
MATCH (n)
WHERE any(k IN labels(n) WHERE k IN ["Purdue_PLC", "Purdue_HMI", "Purdue_EWS",
      "Purdue_Historian", "Purdue_Server", "Purdue_NetworkDevice",
      "Purdue_ProcessAsset", "Purdue_Zone"])
RETURN n
ORDER BY coalesce(n.purdue_level, 9), n.name
LIMIT 100
