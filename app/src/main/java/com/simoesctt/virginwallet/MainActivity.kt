package com.simoesctt.virginwallet

import android.app.Activity
import android.app.AlertDialog
import android.graphics.Color
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.widget.*
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * HYMEN Virgin Sovereign Wallet - offline encrypted vault.
 * No internet permission, no account, no cloud, no trading.
 * All cryptography is in the Rust core (PBKDF2 + ChaCha20 + HMAC-SHA256).
 */
class MainActivity : Activity() {
    private val gold = Color.parseColor("#C9A227")
    private val bg = Color.parseColor("#141210")
    private lateinit var vaultFile: File
    private var password: String? = null
    private lateinit var root: LinearLayout
    private lateinit var status: TextView
    private lateinit var listBox: LinearLayout

    private fun todayYyyymm(): String =
        SimpleDateFormat("yyyyMM", Locale.US).format(Date())
    private fun today(): String =
        SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())

    private fun isPro(): Boolean {
        val f = File(filesDir, "pro-until.txt")
        return f.exists() && f.readText().trim() >= todayYyyymm()
    }

    private fun label(text: String, size: Float = 16f, color: Int = Color.WHITE): TextView =
        TextView(this).apply { this.text = text; textSize = size; setTextColor(color); setPadding(0, 12, 0, 12) }

    private fun field(hint: String, secret: Boolean = false): EditText = EditText(this).apply {
        this.hint = hint
        setTextColor(Color.WHITE); setHintTextColor(Color.GRAY)
        if (secret) inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
    }

    private fun button(text: String, onClick: () -> Unit): Button = Button(this).apply {
        this.text = text; setTextColor(Color.BLACK); setBackgroundColor(gold)
        setOnClickListener { onClick() }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        vaultFile = File(filesDir, "vault.hvsw")
        root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setBackgroundColor(bg); setPadding(48, 48, 48, 48)
        }
        val scroll = ScrollView(this).apply { addView(root) }
        setContentView(scroll)
        showLocked()
    }

    private fun showLocked() {
        password = null
        root.removeAllViews()
        root.addView(label("HYMEN Virgin Sovereign Wallet", 28f, gold))
        root.addView(label("Unbroken. Untouched. Sovereign. Virgin: untouched by any network; sovereign: your keys, your device. " +
            "An offline encrypted vault for seed phrases, private keys and passwords. " +
            "No cloud, no account, no trading, no sending - custody only."))
        val pw = field("Vault password", secret = true)
        root.addView(pw)
        status = label("")
        if (vaultFile.exists()) {
            root.addView(button("Unlock vault") {
                val p = pw.text.toString()
                val r = RustCore.nativeList(vaultFile.absolutePath, p)
                if (r.startsWith("ERR:")) status.text = r.removePrefix("ERR:")
                else { password = p; showVault(r) }
            })
        } else {
            root.addView(label("Create your vault. Choose a long password (12+ characters). " +
                "WARNING: there is no recovery. Lose the password and the vault is gone forever - " +
                "nobody can recover it, including us.", 15f, Color.parseColor("#E8C766")))
            val pw2 = field("Repeat password", secret = true)
            root.addView(pw2)
            root.addView(button("Create vault") {
                if (pw.text.toString() != pw2.text.toString()) { status.text = "Passwords do not match."; return@button }
                val r = RustCore.nativeCreate(vaultFile.absolutePath, pw.text.toString())
                if (r.startsWith("ERR:")) status.text = r.removePrefix("ERR:")
                else { password = pw.text.toString(); refresh() }
            })
        }
        root.addView(status)
        root.addView(label("Free: ${VaultRules.FREE_ENTRY_LIMIT} entries. Pro US\$9/month: unlimited entries. " +
            "Email ${VaultRules.SUPPORT_EMAIL} to subscribe; your unlock code arrives by email."))
    }

    private fun refresh() {
        val p = password ?: return showLocked()
        val r = RustCore.nativeList(vaultFile.absolutePath, p)
        if (r.startsWith("ERR:")) { showLocked(); status.text = r.removePrefix("ERR:") }
        else showVault(r)
    }

    private fun unesc(s: String): String =
        s.replace("\\t", "\t").replace("\\n", "\n").replace("\\\\", "\\")

    private fun showVault(listResult: String) {
        val p = password ?: return
        root.removeAllViews()
        root.addView(label("Your vault", 26f, gold))
        root.addView(label(if (isPro()) "Pro active - unlimited entries."
            else "Free tier - ${VaultRules.FREE_ENTRY_LIMIT} entries. Pro US\$9/month: unlimited."))
        status = label("")
        listBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val lines = listResult.removePrefix("OK\n").removePrefix("OK").lines().filter { it.isNotBlank() }
        if (lines.isEmpty()) listBox.addView(label("(empty vault - add your first secret below)"))
        for (line in lines) {
            val parts = line.split("\t")
            val title = unesc(parts.getOrElse(0) { "" })
            val kind = unesc(parts.getOrElse(1) { "" })
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            row.addView(label("$title  ($kind)", 17f).apply {
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            })
            row.addView(button("Reveal") {
                val r = RustCore.nativeReveal(vaultFile.absolutePath, p, title)
                if (r.startsWith("ERR:")) status.text = r.removePrefix("ERR:")
                else {
                    val body = r.removePrefix("OK\n").split("\t")
                    AlertDialog.Builder(this)
                        .setTitle(title)
                        .setMessage(unesc(body.getOrElse(0) { "" }) +
                            if (body.getOrElse(1) { "" }.isNotBlank()) "\n\nNote: " + unesc(body[1]) else "")
                        .setPositiveButton("Hide") { d, _ -> d.dismiss() }
                        .show()
                }
            })
            row.addView(button("Delete") {
                AlertDialog.Builder(this)
                    .setTitle("Delete '$title'?")
                    .setMessage("This permanently removes the secret from this vault. There is no undo and no recovery.")
                    .setPositiveButton("Delete") { _, _ ->
                        val r = RustCore.nativeRemove(vaultFile.absolutePath, p, title)
                        if (r.startsWith("ERR:")) status.text = r.removePrefix("ERR:") else refresh()
                    }
                    .setNegativeButton("Keep", null).show()
            })
            listBox.addView(row)
        }
        root.addView(listBox)
        root.addView(status)

        root.addView(label("Add a secret", 20f, gold))
        val titleF = field("Title (e.g. Cold seed phrase)")
        val kindF = field("Kind: seed-phrase / private-key / password / note")
        val secretF = field("Secret", secret = true)
        val noteF = field("Note (optional)")
        root.addView(titleF); root.addView(kindF); root.addView(secretF); root.addView(noteF)
        root.addView(button("Add to vault") {
            if (!VaultRules.canAdd(lines.size, isPro())) { status.text = VaultRules.upsell(); return@button }
            val r = RustCore.nativeAdd(vaultFile.absolutePath, p,
                titleF.text.toString().trim(),
                kindF.text.toString().trim().ifBlank { "note" },
                secretF.text.toString(), noteF.text.toString(), today(), isPro())
            if (r.startsWith("ERR:")) status.text = r.removePrefix("ERR:") else refresh()
        })

        if (!isPro()) {
            root.addView(label("Pro unlock", 20f, gold))
            val codeF = field("Monthly unlock code from email")
            root.addView(codeF)
            root.addView(button("Unlock Pro - US\$9/month") {
                val until = RustCore.nativeVerifyPro(codeF.text.toString(), todayYyyymm())
                if (until.isBlank()) status.text = "Code not recognised or expired. Email ${VaultRules.SUPPORT_EMAIL} to subscribe."
                else { File(filesDir, "pro-until.txt").writeText(until); refresh() }
            })
        }
        root.addView(label("Custody warning: this vault protects secrets on this device only. " +
            "Keep a paper backup of anything irreplaceable, stored separately from this phone. " +
            "Never type a seed phrase into a website, and never share it with anyone - " +
            "no support agent will ever ask for it.", 14f, Color.parseColor("#E8C766")))
        root.addView(button("Lock vault") { showLocked() })
    }

    override fun onPause() {
        super.onPause()
        // Lock when leaving the app: secrets should not sit unlocked.
        if (password != null) showLocked()
    }
}
