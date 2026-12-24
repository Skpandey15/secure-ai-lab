package portal;

import java.util.List;
import java.util.Map;

import jakarta.validation.constraints.Size;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@Profile("!vulnerable")
class ProductController {
    /** ORDER BY cannot take a bound parameter, so only these fixed strings ever reach the SQL. */
    private static final Map<String, String> SORTS = Map.of("name", "name", "price", "price");

    private final JdbcClient db;

    ProductController(JdbcClient db) {
        this.db = db;
    }

    @GetMapping("/api/products")
    List<Product> search(@RequestParam(defaultValue = "") @Size(max = 100) String q,
            @RequestParam(defaultValue = "name") String sort) {
        String column = SORTS.get(sort);
        if (column == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown sort");
        }
        String literal = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
        return db.sql("select id, name, price from products where name ilike ? order by " + column + " limit 20")
                .param("%" + literal + "%").query(Product.class).list();
    }
}
