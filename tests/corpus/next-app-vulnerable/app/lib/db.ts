// Fixture: the connection string a generated app often ships with, because
// "it works on my machine". `.invalid` is reserved (RFC 2606) and the password
// is not a working credential; the shape is what the scanner looks for.

const DATABASE_URL = 'postgresql://corpus:CorpusFixturePw1@db.corpus.invalid:5432/corpus'

export function databaseUrl(): string {
  return DATABASE_URL
}
