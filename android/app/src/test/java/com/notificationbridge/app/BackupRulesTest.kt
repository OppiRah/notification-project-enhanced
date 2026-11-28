package com.notificationbridge.app

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

// Static checks of the backup / device-transfer configuration (the source files the build merges).
// What the platform actually does with them on each Android version can only be confirmed on
// devices (e.g. `adb shell bmgr`), which these tests don't do.
class BackupRulesTest {

    private val ns = "http://schemas.android.com/apk/res/android"
    private val allDomains = setOf("root", "file", "database", "sharedpref", "external")

    private fun parse(path: String): Element {
        val factory = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
        return factory.newDocumentBuilder().parse(File(path)).documentElement
    }

    private fun excludedDomains(section: Element): Set<String> {
        val excludes = section.getElementsByTagName("exclude")
        return (0 until excludes.length).map { excludes.item(it) as Element }
            .filter { it.getAttribute("path") == "." }
            .map { it.getAttribute("domain") }.toSet()
    }

    @Test
    fun `the manifest disables backup and points at both rule files`() {
        val application = parse("src/main/AndroidManifest.xml").getElementsByTagName("application").item(0) as Element

        assertEquals("false", application.getAttributeNS(ns, "allowBackup"))
        assertEquals("@xml/backup_rules", application.getAttributeNS(ns, "fullBackupContent"))
        assertEquals("@xml/data_extraction_rules", application.getAttributeNS(ns, "dataExtractionRules"))
    }

    @Test
    fun `Android 10-11 backup excludes every domain`() {
        val root = parse("src/main/res/xml/backup_rules.xml")

        assertEquals("full-backup-content", root.tagName)
        assertEquals(allDomains, excludedDomains(root))
        assertEquals(0, root.getElementsByTagName("include").length)
    }

    @Test
    fun `Android 12+ cloud backup and device transfer exclude every domain`() {
        val root = parse("src/main/res/xml/data_extraction_rules.xml")

        for (section in listOf("cloud-backup", "device-transfer")) {
            val element = root.getElementsByTagName(section).item(0) as Element?
            assertTrue("$section section present", element != null)
            assertEquals(section, allDomains, excludedDomains(element!!))
        }
        assertEquals(0, root.getElementsByTagName("include").length)
    }
}
