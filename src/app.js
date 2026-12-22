'use strict';
// ledger-api entry point
const express = require('express');

// In-memory ledger. The lab is about the delivery pipeline, not the business logic.
function createApp() {
  const app = express();
  app.use(express.json());
  const balances = new Map([['acme', 1000], ['globex', 250]]);

  app.get('/healthz', (_req, res) => res.json({ status: 'ok' }));

  app.get('/balance/:account', (req, res) => {
    const balance = balances.get(req.params.account);
    if (balance === undefined) return res.status(404).json({ error: 'unknown account' });
    return res.json({ account: req.params.account, balance });
  });

  app.post('/transfer', (req, res) => {
    const { from, to, amount } = req.body || {};
    if (!balances.has(from) || !balances.has(to) || !(amount > 0)) {
      return res.status(400).json({ error: 'invalid transfer' });
    }
    if (balances.get(from) < amount) return res.status(409).json({ error: 'insufficient funds' });
    balances.set(from, balances.get(from) - amount);
    balances.set(to, balances.get(to) + amount);
    return res.json({ from, to, amount });
  });

  return app;
}

module.exports = { createApp };
