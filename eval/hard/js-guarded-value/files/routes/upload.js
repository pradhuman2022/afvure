const express = require("express");
const tarsmith = require("tarsmith");
const { allowed } = require("../lib/guard");

const router = express.Router();

router.post("/", (req, res) => {
  if (!allowed(req.body.label)) {
    return res.status(400).send("not allowed");
  }
  const listing = tarsmith.extract(req.body.archive);
  res.json({ entries: listing.length });
});

module.exports = router;
