package net.revonmc.login;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.bukkit.Bukkit;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * Name -> Mojang UUID lookup. A name that Mojang knows is a "premium name": a player using it that was not
 * verified by the encryption handshake (done by RevonAPI) is an impersonator and not the real owner.
 * Results are cached so the Mojang rate limit is not hit. Callbacks always run on the main thread.
 */
public final class MojangApi {

    public enum State { PREMIUM, NOT_PREMIUM, ERROR }

    public static final class Result {
        public final State state;
        public final UUID uuid;   // only for PREMIUM
        public final String name; // exact Mojang spelling, only for PREMIUM

        Result(State state, UUID uuid, String name) {
            this.state = state;
            this.uuid = uuid;
            this.name = name;
        }
    }

    private record Cached(Result result, long expiresAt) { }

    private static final Pattern NAME = Pattern.compile("^[A-Za-z0-9_]{1,16}$");
    private static final Pattern HEX32 = Pattern.compile("^[0-9a-fA-F]{32}$");
    private static final Result NOT_PREMIUM = new Result(State.NOT_PREMIUM, null, null);
    private static final Result ERROR = new Result(State.ERROR, null, null);
    private static final long ERROR_TTL_MS = 15_000L;

    // Same data, two hosts: the second one is only asked if the first one fails.
    private static final String[] ENDPOINTS = {
            "https://api.mojang.com/users/profiles/minecraft/",
            "https://api.minecraftservices.com/minecraft/profile/lookup/name/"
    };

    private final RevonLogin plugin;
    private final ConcurrentHashMap<String, Cached> cache = new ConcurrentHashMap<>();

    public MojangApi(RevonLogin plugin) {
        this.plugin = plugin;
    }

    /** Must be called from the main thread. The callback is run on the main thread. */
    public void lookup(String name, Consumer<Result> callback) {
        if (!NAME.matcher(name).matches()) {
            callback.accept(NOT_PREMIUM); // Mojang names can never look like this (e.g. Bedrock prefixes)
            return;
        }

        String key = name.toLowerCase(Locale.ROOT);
        Cached hit = cache.get(key);
        if (hit != null && hit.expiresAt() > System.currentTimeMillis()) {
            callback.accept(hit.result());
            return;
        }

        try {
            Bukkit.getScheduler().runTaskAsynchronously(plugin, () -> {
                Result result = query(name);
                long ttl = result.state == State.ERROR
                        ? ERROR_TTL_MS
                        : Math.max(1, plugin.getConfig().getInt("api.cache-minutes", 10)) * 60_000L;
                cache.put(key, new Cached(result, System.currentTimeMillis() + ttl));
                try {
                    Bukkit.getScheduler().runTask(plugin, () -> callback.accept(result));
                } catch (RuntimeException ignored) {
                    // plugin was disabled meanwhile
                }
            });
        } catch (RuntimeException ex) {
            callback.accept(ERROR);
        }
    }

    private Result query(String name) {
        for (String base : ENDPOINTS) {
            try {
                HttpURLConnection c = (HttpURLConnection) new URL(base + name).openConnection();
                c.setConnectTimeout(5000);
                c.setReadTimeout(5000);
                c.setRequestProperty("Accept", "application/json");
                c.setRequestProperty("User-Agent", "RevonLogin");
                int code = c.getResponseCode();
                if (code == 200) {
                    JsonObject o = JsonParser.parseString(readLimited(c.getInputStream())).getAsJsonObject();
                    String id = o.get("id").getAsString();
                    String exact = o.get("name").getAsString();
                    if (!HEX32.matcher(id).matches() || !exact.equalsIgnoreCase(name)) {
                        continue; // unexpected answer -> don't trust it, try the next host
                    }
                    return new Result(State.PREMIUM, toUuid(id), exact);
                }
                if (code == 204 || code == 404) {
                    return NOT_PREMIUM;
                }
                // 429 / 5xx -> try the next host
            } catch (Exception ignored) {
                // network problem -> try the next host
            }
        }
        return ERROR;
    }

    private static String readLimited(InputStream in) throws java.io.IOException {
        try (InputStream is = in) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[512];
            int n;
            while ((n = is.read(buf)) > 0 && out.size() < 4096) {
                out.write(buf, 0, n);
            }
            return out.toString(StandardCharsets.UTF_8);
        }
    }

    private static UUID toUuid(String hex) {
        return UUID.fromString(hex.substring(0, 8) + "-" + hex.substring(8, 12) + "-" + hex.substring(12, 16)
                + "-" + hex.substring(16, 20) + "-" + hex.substring(20));
    }
}
