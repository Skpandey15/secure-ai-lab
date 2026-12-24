package portal;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/** Saves documents in pieces and finds the closest ones. The database rows are not filtered here. */
@Component
class DocumentStore {
    private static final int PIECE = 500;
    private final JdbcClient db;
    private final Embedder embedder;

    DocumentStore(JdbcClient db, Embedder embedder) {
        this.db = db;
        this.embedder = embedder;
    }

    record Piece(String text, String point) {}

    record Summary(int id, String name, String owner, boolean shared) {}

    record Found(String name, String owner, String content) {}

    /** Slow work (the model) happens here, before any database transaction is opened. */
    List<Piece> split(String text) {
        var pieces = new ArrayList<Piece>();
        for (int i = 0; i < text.length(); i += PIECE) {
            String part = text.substring(i, Math.min(text.length(), i + PIECE));
            pieces.add(new Piece(part, point(part)));
        }
        return pieces;
    }

    String point(String text) {
        return Arrays.toString(embedder.embed(text));
    }

    Summary save(String owner, boolean shared, String name, List<Piece> pieces) {
        int id = db.sql("insert into documents (owner, shared, name) values (?, ?, ?) returning id")
                .params(owner, shared, name).query(Integer.class).single();
        pieces.forEach(p -> db.sql("insert into chunks (document_id, content, embedding) values (?, ?, cast(? as vector))")
                .params(id, p.text(), p.point()).update());
        return new Summary(id, name, owner, shared);
    }

    List<Summary> list() {
        return db.sql("select id, name, owner, shared from documents order by id").query(Summary.class).list();
    }

    List<Found> closest(String point) {
        return db.sql("""
                select d.name, d.owner, c.content from chunks c join documents d on d.id = c.document_id
                order by c.embedding <=> cast(? as vector) limit 3""")
                .param(point).query(Found.class).list();
    }
}
