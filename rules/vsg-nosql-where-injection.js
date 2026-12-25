const express = require("express");
const db = require("./db");
const app = express();

app.get("/tickets/assigned/:who", (req, res) => {
  const who = req.params.who.trim();
  // ruleid: vsg-nosql-where-injection
  db.tickets.find({ $where: "this.assignee == " + who }).then((rows) => res.json(rows));
});

app.get("/shipments/lookup/:code", (req, res) => {
  const code = decodeURIComponent(req.params.code);
  // ruleid: vsg-nosql-where-injection
  db.shipments.find({ $where: `this.trackingCode === '${code}'` }).then((rows) => res.json(rows));
});

app.post("/search", (req, res) => {
  // ruleid: vsg-nosql-where-injection
  db.items.find({ status: "open", $where: req.body.expression }).then((r) => res.json(r));
});

app.get("/mongoose", (req, res) => {
  // ruleid: vsg-nosql-where-injection
  Item.$where(req.query.filter).exec((err, rows) => res.json(rows));
});

app.get("/safe-filter/:who", (req, res) => {
  // ok: vsg-nosql-where-injection
  db.tickets.find({ assignee: req.params.who }).then((rows) => res.json(rows));
});

app.get("/safe-constant", (req, res) => {
  // ok: vsg-nosql-where-injection
  db.tickets.find({ $where: "this.priority > 3" }).then((rows) => res.json(rows));
});

app.get("/safe-number/:queue", (req, res) => {
  const queue = parseInt(req.params.queue, 10);
  // ok: vsg-nosql-where-injection
  db.tickets.find({ $where: "this.queue == " + queue }).then((rows) => res.json(rows));
});
