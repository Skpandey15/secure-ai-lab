-- DELIBERATELY INSECURE: without the index, simultaneous requests can create several refunds (A10)
drop index one_refund_per_order;
