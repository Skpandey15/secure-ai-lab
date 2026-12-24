package portal;

import java.util.List;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** What goes in and out of the assistant. */
final class Chat {
    private Chat() {}

    record Request(@NotBlank @Size(max = 500) String message, String conversation) {}

    /** "actions" is written by the server from what really happened, never by the model (AI11). */
    record Reply(String reply, List<String> actions) {}

    record Turn(String user, String assistant) {}
}
