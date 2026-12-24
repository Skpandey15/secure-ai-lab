package lab.shared;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** The size limit only applies where a controller asks for validation with @Valid. */
public record ChatRequest(@NotBlank @Size(max = 500) String message) {}
