package net.revonmc.login;

import org.bukkit.Bukkit;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.scheduler.BukkitTask;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.File;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

public class AuthManager {

    private static final Pattern NAME = Pattern.compile("^[A-Za-z0-9_]{1,16}$");
    /** New hashes use this; old hashes keep the iteration count stored inside them. */
    private static final int ITER = 120_000;

    private final RevonLogin plugin;
    private final MojangApi mojang;
    private final File file;
    private final YamlConfiguration data;

    private final Set<UUID> authed = ConcurrentHashMap.newKeySet();
    /** Players waiting for an answer (Mojang API / premium verification). They can neither /login nor /register. */
    private final Set<UUID> pending = ConcurrentHashMap.newKeySet();
    private final Map<UUID, List<BukkitTask>> tasks = new HashMap<>();
    /** name -> {failed attempts, locked-until millis}. Survives re-joining, so brute force by reconnecting fails. */
    private final Map<String, long[]> failures = new ConcurrentHashMap<>();

    public AuthManager(RevonLogin plugin) {
        this.plugin = plugin;
        this.mojang = new MojangApi(plugin);
        plugin.getDataFolder().mkdirs();
        this.file = new File(plugin.getDataFolder(), "accounts.yml");
        this.data = YamlConfiguration.loadConfiguration(file);
    }

    public MojangApi mojang() { return mojang; }

    // ---------- storage ----------
    private String key(String name) {
        return "players." + name.toLowerCase(Locale.ROOT).replace('.', '_');
    }

    public synchronized void save() {
        try { data.save(file); } catch (IOException e) { plugin.getLogger().severe("Save failed: " + e.getMessage()); }
    }

    public boolean isValidName(String n) { return NAME.matcher(n).matches(); }
    public synchronized boolean isPremium(String name) { return data.getBoolean(key(name) + ".premium", false); }
    public synchronized boolean isRegistered(String name) { return data.getString(key(name) + ".hash") != null; }
    public synchronized String premiumUuid(String name) { return data.getString(key(name) + ".premium-uuid"); }

    /** Marks the name as a protected premium name and remembers the Mojang UUID of its owner. */
    public synchronized void setPremium(String name, UUID mojangUuid) {
        String k = key(name);
        boolean dirty = !data.getBoolean(k + ".premium", false);
        data.set(k + ".premium", true);
        if (mojangUuid != null && !mojangUuid.toString().equals(data.getString(k + ".premium-uuid"))) {
            data.set(k + ".premium-uuid", mojangUuid.toString());
            dirty = true;
        }
        if (dirty) save();
    }

    public synchronized void unregister(String name) {
        data.set(key(name), null); // only login data; inventory/world data is never touched
        save();
    }

    public synchronized void setPassword(String name, String pass) {
        data.set(key(name) + ".hash", hash(pass));
        save();
    }

    public boolean checkPassword(String name, String pass) {
        String stored;
        synchronized (this) { stored = data.getString(key(name) + ".hash"); }
        if (stored == null) return false;
        String[] p = stored.split("\\$");
        if (p.length != 4) return false;
        try {
            byte[] salt = Base64.getDecoder().decode(p[2]);
            byte[] expected = Base64.getDecoder().decode(p[3]);
            return MessageDigest.isEqual(expected, pbkdf2(pass, salt, Integer.parseInt(p[1])));
        } catch (Exception e) { return false; }
    }

    private String hash(String pass) {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return "pbkdf2$" + ITER + "$" + Base64.getEncoder().encodeToString(salt) + "$"
                + Base64.getEncoder().encodeToString(pbkdf2(pass, salt, ITER));
    }

    private byte[] pbkdf2(String pass, byte[] salt, int iter) {
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(new PBEKeySpec(pass.toCharArray(), salt, iter, 256)).getEncoded();
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    // ---------- config helpers ----------
    public boolean isVerifiedMode() {
        return !"FLAG".equalsIgnoreCase(plugin.getConfig().getString("premium.mode", "VERIFIED"));
    }

    private boolean crackedAllowed() { return plugin.getConfig().getBoolean("cracked.allow", true); }

    private boolean kickOnApiError() {
        return !"ALLOW".equalsIgnoreCase(plugin.getConfig().getString("api.on-error", "KICK"));
    }

    // ---------- state ----------
    public boolean isAuthed(Player p) { return authed.contains(p.getUniqueId()); }
    public boolean isPending(Player p) { return pending.contains(p.getUniqueId()); }

    public void markAuthed(Player p) {
        authed.add(p.getUniqueId());
        failures.remove(p.getName().toLowerCase(Locale.ROOT));
        cancelTasks(p.getUniqueId());
        p.resetTitle();
    }

    /**
     * Called on the main thread when RevonAPI proved (Mojang encryption handshake + session server) that this
     * player owns the premium account, or when beginAuth trusts an already verified UUID.
     */
    public void onVerifiedPremium(Player p, UUID mojangUuid) {
        if (!p.isOnline()) return;
        boolean was = authed.contains(p.getUniqueId());
        cancelTasks(p.getUniqueId());
        failures.remove(p.getName().toLowerCase(Locale.ROOT));
        authed.add(p.getUniqueId());
        setPremium(p.getName(), mojangUuid); // protects this name from cracked impersonators from now on
        p.resetTitle();
        if (!was) p.sendMessage(plugin.msg("premium"));
    }

    /** @return attempts left; 0 means the name is now locked out. */
    public int failAttempt(Player p) {
        int max = plugin.getConfig().getInt("max-attempts", 5);
        long[] f = failures.computeIfAbsent(p.getName().toLowerCase(Locale.ROOT), k -> new long[2]);
        synchronized (f) {
            f[0]++;
            if (f[0] >= max) {
                f[0] = 0;
                f[1] = System.currentTimeMillis() + plugin.getConfig().getInt("security.lockout-seconds", 300) * 1000L;
                return 0;
            }
            return (int) (max - f[0]);
        }
    }

    /** True while this name is locked after too many wrong passwords. */
    public boolean isLockedOut(String name) {
        long[] f = failures.get(name.toLowerCase(Locale.ROOT));
        if (f == null) return false;
        synchronized (f) { return f[1] > System.currentTimeMillis(); }
    }

    public void quit(Player p) {
        authed.remove(p.getUniqueId());
        cancelTasks(p.getUniqueId());
    }

    private void cancelTasks(UUID id) {
        pending.remove(id);
        List<BukkitTask> l = tasks.remove(id);
        if (l != null) l.forEach(BukkitTask::cancel);
    }

    // ---------- the decision: premium or cracked? ----------
    /** Called on join / after /renlogin unregister. Never lets anybody through until the decision is made. */
    public void beginAuth(Player p) {
        final UUID id = p.getUniqueId();
        final String name = p.getName();
        cancelTasks(id);
        authed.remove(id);

        if (!isVerifiedMode()) { // FLAG mode (insecure, kept for old setups)
            if (isPremium(name)) {
                authed.add(id);
                p.sendMessage(plugin.msg("premium"));
            } else {
                prompt(p);
            }
            return;
        }

        // 1) online-mode=true: the server itself already verified every player with Mojang.
        if (Bukkit.getOnlineMode()) {
            onVerifiedPremium(p, id);
            return;
        }

        // 2) online (v4) UUID on an offline server = RevonAPI premiumUuid mode or a proxy. A proxy with weak
        //    forwarding could fake it, so we compare it with what the Mojang API says for this name.
        if (id.version() == 4) {
            if (!plugin.getConfig().getBoolean("premium.api-double-check-uuid", true)) {
                onVerifiedPremium(p, id);
                return;
            }
            pending.add(id);
            mojang.lookup(name, r -> {
                if (!p.isOnline() || !pending.contains(id)) return;
                if (r.state == MojangApi.State.PREMIUM && id.equals(r.uuid)) {
                    onVerifiedPremium(p, id);
                } else if (r.state == MojangApi.State.ERROR && !kickOnApiError()) {
                    onVerifiedPremium(p, id);
                } else {
                    p.kickPlayer(plugin.msg(r.state == MojangApi.State.ERROR ? "api-error" : "premium-uuid-mismatch"));
                }
            });
            return;
        }

        // 3) server that only accepts verified premium players
        if (!crackedAllowed()) {
            waitForVerification(p, "cracked-not-allowed");
            return;
        }

        // 4) name already protected by a verified premium owner: only RevonAPI can confirm the real owner
        if (isPremium(name)) {
            waitForVerification(p, "premium-name-protected");
            return;
        }

        // 5) existing cracked (password) account keeps working as before
        if (isRegistered(name)) {
            prompt(p);
            return;
        }

        // 6) unknown name: ask the Mojang API. A name that exists at Mojang belongs to a premium account.
        if (!plugin.getConfig().getBoolean("premium.protect-unknown-premium-names", true)) {
            prompt(p);
            return;
        }
        pending.add(id);
        mojang.lookup(name, r -> {
            if (!p.isOnline() || isAuthed(p) || !pending.contains(id)) return; // verified meanwhile / left
            switch (r.state) {
                case PREMIUM:
                    // Real owner: RevonAPI confirms him within a moment. A cracked client never will.
                    waitForVerification(p, "premium-name-protected");
                    break;
                case NOT_PREMIUM:
                    prompt(p);
                    break;
                default:
                    if (kickOnApiError()) p.kickPlayer(plugin.msg("api-error"));
                    else prompt(p);
            }
        });
    }

    /** Locks the player and kicks him with {@code kickKey} unless RevonAPI verifies him in time. */
    private void waitForVerification(Player p, String kickKey) {
        final UUID id = p.getUniqueId();
        pending.add(id);
        p.sendMessage(plugin.msg("premium-verifying"));
        int wait = plugin.getConfig().getInt("premium.verify-wait-ticks", 100);
        List<BukkitTask> list = new ArrayList<>();
        list.add(Bukkit.getScheduler().runTaskLater(plugin, () -> {
            if (p.isOnline() && !isAuthed(p)) p.kickPlayer(plugin.msg(kickKey));
        }, wait));
        tasks.put(id, list);
    }

    /** Cracked player: /register or /login with title + chat reminder and a timeout. */
    private void prompt(Player p) {
        final UUID id = p.getUniqueId();
        pending.remove(id);
        List<BukkitTask> list = new ArrayList<>();
        int interval = plugin.getConfig().getInt("prompt-interval-ticks", 60);
        list.add(Bukkit.getScheduler().runTaskTimer(plugin, () -> {
            if (!p.isOnline() || isAuthed(p)) return;
            boolean reg = isRegistered(p.getName());
            String k = reg ? "login" : "register";
            p.sendTitle(plugin.msg("title-" + k), plugin.msg("subtitle-" + k), 0, interval + 20, 10);
            p.sendMessage(plugin.msg("chat-" + k));
        }, 0L, interval));

        int timeout = plugin.getConfig().getInt("login-timeout-seconds", 60);
        list.add(Bukkit.getScheduler().runTaskLater(plugin, () -> {
            if (p.isOnline() && !isAuthed(p)) p.kickPlayer(plugin.msg("timeout"));
        }, timeout * 20L));
        tasks.put(id, list);
    }
}
