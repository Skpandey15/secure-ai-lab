package portal;

import java.util.List;

import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** DELIBERATELY INSECURE. */
@RestController
@Profile("vulnerable")
class VulnerableProductController {
    private final JdbcClient db;

    VulnerableProductController(JdbcClient db) {
        this.db = db;
    }

    @GetMapping("/api/products")
    List<Product> search(@RequestParam(defaultValue = "") String q, @RequestParam(defaultValue = "name") String sort) {
        // FLAW (D1): user input becomes part of the SQL text
        String sql = "select id, name, price from products where name ilike '%" + q + "%' order by " + sort;
        return db.sql(sql).query(Product.class).list();
    }
}
