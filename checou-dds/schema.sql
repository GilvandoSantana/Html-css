CREATE TABLE IF NOT EXISTS contatos (
  id INTEGER PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  nome TEXT NOT NULL,
  novidades INTEGER NOT NULL DEFAULT 0,
  origem TEXT NOT NULL DEFAULT 'direto',
  downloads INTEGER NOT NULL DEFAULT 1,
  criado_em TEXT NOT NULL DEFAULT (datetime('now')),
  ultimo_em TEXT NOT NULL DEFAULT (datetime('now'))
);
