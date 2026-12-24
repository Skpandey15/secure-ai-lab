package portal;

import java.math.BigDecimal;

public record Refund(int id, int orderId, String owner, BigDecimal amount, String status, String reason) {}
