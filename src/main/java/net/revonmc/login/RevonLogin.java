package net.revonmc.login;

import org.bukkit.Bukkit;
import org.bukkit.ChatColor;
import org.bukkit.entity.Player;
import org.bukkit.plugin.java.JavaPlugin;

import java.util.UUID;

/** RevonLogin - free login/register plugin. Copyright RevonMC. */
public class RevonLogin extends JavaPlugin {

    private AuthManager auth;

    @Override
    public void onEnable() {
        saveDefaultConfig();
        auth = new AuthManager(this);
        getServer().getPluginManager().registerEvents(new AuthListener(this, auth), this);

        Commands cmds = new Commands(this, auth);
        for (String c : new String[]{"login", "register", "renlogin", "renpremium"}) {
            getCommand(c).setExecutor(cmds);
        }

        if (getServer().getOnlineMode()) {
            getLogger().info("online-mode=true: every player is verified by Mojang, so everybody counts as premium. "
                    + "Minecraft itself rejects cracked clients before any plugin runs; to accept cracked players "
                    + "set online-mode=false and install RevonAPI + ProtocolLib (premium stays verified).");
        } else if (auth.isVerifiedMode()) {
            // Run after every plugin finished loading, so RevonAPI is ready.
            getServer().getScheduler().runTaskLater(this, this::checkPremiumProvider, 40L);
        }
        // Players already online (after /reload)
        getServer().getOnlinePlayers().forEach(auth::beginAuth);
        getLogger().info("RevonLogin enabled - by RevonMC");
    }

    @Override
    public void onDisable() {
        if (auth != null) auth.save();
    }

    private void checkPremiumProvider() {
        if (getServer().getPluginManager().getPlugin("RevonAPI") == null) {
            getLogger().warning("premium.mode=VERIFIED but RevonAPI is not installed (offline-mode): "
                    + "premium players cannot be verified, only the Mojang name check protects premium names. "
                    + "Install RevonAPI + ProtocolLib.");
        } else {
            getLogger().info("Premium verification provided by RevonAPI.");
        }
    }

    // ---- Public API used by RevonAPI (do not rename) ----

    /** Called by RevonAPI (any thread) when Mojang verified this player. Mojang UUID of the account included. */
    public void apiVerifiedPremium(Player p, UUID mojangUuid) {
        Bukkit.getScheduler().runTask(this, () -> auth.onVerifiedPremium(p, mojangUuid));
    }

    /** Older RevonAPI builds call this one. */
    public void apiVerifiedPremium(Player p) {
        apiVerifiedPremium(p, null);
    }

    /** Called by RevonAPI (any thread): does a password account with this name exist? */
    public boolean apiIsRegistered(String name) {
        return auth.isRegistered(name);
    }

    public String msg(String key) {
        String s = getConfig().getString("messages." + key, key);
        return ChatColor.translateAlternateColorCodes('&', s);
    }
}
