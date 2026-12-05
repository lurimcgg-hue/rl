package net.revonmc.login;

import org.bukkit.Bukkit;
import org.bukkit.command.*;
import org.bukkit.entity.Player;

import java.util.Locale;

public class Commands implements CommandExecutor {

    private final RevonLogin plugin;
    private final AuthManager auth;

    public Commands(RevonLogin plugin, AuthManager auth) {
        this.plugin = plugin;
        this.auth = auth;
    }

    @Override
    public boolean onCommand(CommandSender s, Command cmd, String label, String[] a) {
        switch (cmd.getName().toLowerCase(Locale.ROOT)) {
            case "register": return register(s, a);
            case "login": return login(s, a);
            case "renlogin": return renlogin(s, a);
            case "renpremium": return renpremium(s, a);
        }
        return false;
    }

    /** Handles premium / pending players before the password logic. @return true if the command is finished. */
    private boolean blockedByPremium(Player p) {
        if (auth.isPending(p)) { p.sendMessage(plugin.msg("premium-verifying")); return true; }
        if (auth.isVerifiedMode() && auth.isPremium(p.getName())) {
            p.sendMessage(plugin.msg(auth.isAuthed(p) ? "premium" : "premium-verifying"));
            return true;
        }
        return false;
    }

    private boolean register(CommandSender s, String[] a) {
        if (!(s instanceof Player)) return true;
        Player p = (Player) s;
        if (blockedByPremium(p)) return true;
        if (auth.isRegistered(p.getName())) { p.sendMessage(plugin.msg(auth.isAuthed(p) ? "already-logged" : "already-registered")); return true; }
        if (auth.isLockedOut(p.getName())) { p.kickPlayer(plugin.msg("locked-out")); return true; }
        if (a.length != 2) { p.sendMessage(plugin.msg("usage-register")); return true; }
        if (!a[0].equals(a[1])) { p.sendMessage(plugin.msg("mismatch")); return true; }
        int min = plugin.getConfig().getInt("min-password-length", 4);
        int max = plugin.getConfig().getInt("max-password-length", 32);
        if (a[0].length() < min) { p.sendMessage(plugin.msg("too-short").replace("%min%", "" + min)); return true; }
        if (a[0].length() > max) { p.sendMessage(plugin.msg("too-long").replace("%max%", "" + max)); return true; }
        auth.setPassword(p.getName(), a[0]);
        auth.markAuthed(p);
        p.sendMessage(plugin.msg("registered"));
        return true;
    }

    private boolean login(CommandSender s, String[] a) {
        if (!(s instanceof Player)) return true;
        Player p = (Player) s;
        if (blockedByPremium(p)) return true;
        if (auth.isAuthed(p)) { p.sendMessage(plugin.msg("already-logged")); return true; }
        if (!auth.isRegistered(p.getName())) { p.sendMessage(plugin.msg("not-registered")); return true; }
        if (auth.isLockedOut(p.getName())) { p.kickPlayer(plugin.msg("locked-out")); return true; }
        if (a.length != 1) { p.sendMessage(plugin.msg("usage-login")); return true; }
        if (auth.checkPassword(p.getName(), a[0])) {
            auth.markAuthed(p);
            p.sendMessage(plugin.msg("logged-in"));
        } else {
            int left = auth.failAttempt(p);
            if (left <= 0) p.kickPlayer(plugin.msg("too-many-attempts"));
            else p.sendMessage(plugin.msg("wrong-password").replace("%left%", "" + left));
        }
        return true;
    }

    private boolean renlogin(CommandSender s, String[] a) {
        if (!s.hasPermission("revonlogin.admin")) { s.sendMessage(plugin.msg("no-permission")); return true; }
        if (a.length == 2 && a[0].equalsIgnoreCase("unregister")) {
            String name = a[1];
            if (!auth.isValidName(name)) { s.sendMessage(plugin.msg("invalid-name")); return true; }
            if (!auth.isRegistered(name) && !auth.isPremium(name)) {
                s.sendMessage(plugin.msg("admin-not-found").replace("%name%", name)); return true;
            }
            auth.unregister(name);
            Player t = Bukkit.getPlayerExact(name);
            if (t != null) auth.beginAuth(t); // decides again: premium / register
            s.sendMessage(plugin.msg("admin-unregistered").replace("%name%", name));
            return true;
        }
        if (a.length == 3 && a[0].equalsIgnoreCase("pass")) {
            String name = a[1];
            if (!auth.isValidName(name)) { s.sendMessage(plugin.msg("invalid-name")); return true; }
            if (!auth.isRegistered(name)) {
                s.sendMessage(plugin.msg("admin-not-found").replace("%name%", name)); return true;
            }
            int min = plugin.getConfig().getInt("min-password-length", 4);
            int max = plugin.getConfig().getInt("max-password-length", 32);
            if (a[2].length() < min) { s.sendMessage(plugin.msg("too-short").replace("%min%", "" + min)); return true; }
            if (a[2].length() > max) { s.sendMessage(plugin.msg("too-long").replace("%max%", "" + max)); return true; }
            auth.setPassword(name, a[2]);
            s.sendMessage(plugin.msg("admin-pass-changed").replace("%name%", name));
            return true;
        }
        if (a.length == 2 && a[0].equalsIgnoreCase("info")) {
            String name = a[1];
            if (!auth.isValidName(name)) { s.sendMessage(plugin.msg("invalid-name")); return true; }
            String uuid = auth.premiumUuid(name);
            s.sendMessage(plugin.msg("admin-info")
                    .replace("%name%", name)
                    .replace("%type%", auth.isPremium(name) ? "PREMIUM" : (auth.isRegistered(name) ? "CRACKED" : "UNKNOWN"))
                    .replace("%uuid%", uuid == null ? "-" : uuid));
            return true;
        }
        s.sendMessage(plugin.msg("admin-usage"));
        return true;
    }

    private boolean renpremium(CommandSender s, String[] a) {
        if (!s.hasPermission("revonlogin.admin")) { s.sendMessage(plugin.msg("no-permission")); return true; }
        if (a.length != 1) { s.sendMessage(plugin.msg("admin-usage-premium")); return true; }
        final String name = a[0];
        if (!auth.isValidName(name)) { s.sendMessage(plugin.msg("invalid-name")); return true; }
        auth.mojang().lookup(name, r -> {
            if (r.state == MojangApi.State.ERROR) { s.sendMessage(plugin.msg("admin-premium-error")); return; }
            if (r.state == MojangApi.State.NOT_PREMIUM) { s.sendMessage(plugin.msg("admin-premium-fail").replace("%name%", name)); return; }
            auth.setPremium(name, r.uuid); // name + the Mojang UUID of its owner
            Player t = Bukkit.getPlayerExact(name);
            if (t != null) auth.beginAuth(t);
            s.sendMessage(plugin.msg(auth.isVerifiedMode() ? "admin-premium-ok-verified" : "admin-premium-ok").replace("%name%", name));
        });
        return true;
    }
}
