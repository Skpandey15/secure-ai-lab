package portal;

import java.math.BigDecimal;

public record Order(int id, String owner, BigDecimal total, String address) {}
