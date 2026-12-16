package io.github.extencil.ipthc.validation;

import io.github.extencil.ipthc.api.LookupMode;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class TargetValidatorTest {

    private static TargetValidator validator;

    @BeforeAll
    static void setUp() {
        validator = new TargetValidator(PublicSuffixList.getDefault());
    }

    @Test
    void bundledPublicSuffixListLoadsIcannRules() {
        PublicSuffixList psl = validator.publicSuffixList();
        assertTrue(psl.ruleCount() > 1000, "Expected >1000 ICANN PSL rules");
        assertTrue(psl.isValidTld("com"));
        assertTrue(psl.isValidTld("org"));
        assertTrue(psl.isValidTld("br"));
        assertFalse(psl.isValidTld("local"));
        assertFalse(psl.isValidTld("nonexistenttldxyz"));

        // ICANN section only: github.io is a registrable apex domain, NOT a bare public suffix
        assertEquals("io", psl.findPublicSuffix("github.io"));
        assertEquals("github.io", psl.extractApexDomain("github.io"));
        assertEquals("github.io", psl.extractApexDomain("user.github.io"));

        // Multi-level ICANN public suffixes
        assertEquals("co.uk", psl.findPublicSuffix("example.co.uk"));
        assertEquals("example.co.uk", psl.extractApexDomain("api.example.co.uk"));
        assertNull(psl.extractApexDomain("co.uk"));

        // PSL wildcard and exception rules (*.ck and !www.ck)
        assertEquals("ck", psl.findPublicSuffix("www.ck"));
        assertEquals("www.ck", psl.extractApexDomain("www.ck"));
        assertEquals("foo.ck", psl.findPublicSuffix("bar.foo.ck"));
        assertEquals("bar.foo.ck", psl.extractApexDomain("bar.foo.ck"));
    }

    @Test
    void validDomainsNormalizeAndExtractApex() {
        ValidationResult r1 = validator.validateForMode("https://API.Staging.Example.COM:8443/v1/test?a=1", LookupMode.SUBDOMAINS);
        assertTrue(r1.isValid());
        assertEquals(ValidationResult.TargetKind.DOMAIN, r1.kind());
        assertEquals("api.staging.example.com", r1.normalizedTarget());
        assertEquals("example.com", r1.apexDomain());
        assertFalse(r1.isApexDomain());

        ValidationResult r2 = validator.validateForMode("thc.org.", LookupMode.SUBDOMAINS);
        assertTrue(r2.isValid());
        assertEquals("thc.org", r2.normalizedTarget());
        assertTrue(r2.isApexDomain());

        ValidationResult r3 = validator.validateForMode("github.io", LookupMode.CNAME);
        assertTrue(r3.isValid());
        assertEquals("github.io", r3.normalizedTarget());
        assertTrue(r3.isApexDomain());

        ValidationResult idn = validator.validateForMode("münchen.de", LookupMode.SUBDOMAINS);
        assertTrue(idn.isValid());
        assertEquals("xn--mnchen-3ya.de", idn.normalizedTarget());

        // Multi-label ICANN public suffixes accepted by official IP.THC.ORG API
        for (String multiLabelSuffix : List.of("net.br", "com.br", "co.uk", "gov.br")) {
            ValidationResult ml = validator.validateForMode(multiLabelSuffix, LookupMode.SUBDOMAINS);
            assertTrue(ml.isValid(), "Should accept multi-label ICANN suffix: " + multiLabelSuffix);
            assertEquals(multiLabelSuffix, ml.normalizedTarget());
            assertTrue(ml.isApexDomain());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "   ",
            "localhost",
            "intranet",
            "app.local",
            "corp.internal",
            "printer.lan",
            "router.home",
            "host.corp",
            "foo.localdomain",
            "bad.invalid",
            "site.test",
            "demo.example",
            "hidden.onion",
            "1.1.1.1.in-addr.arpa",
            "fake.notarealtldxyz",
            "com",
            "org",
            "br",
            "*.example.com",
            "-bad.example.com",
            "bad-.example.com",
            "has space.example.com",
            "1.1.1.1",
            "8.8.8.0/24",
            "2606:4700:4700::1111",
            "ftp://example.com",
            "https://user:pass@example.com"
    })
    void invalidDomainsAreBlocked(String input) {
        assertFalse(validator.validateForMode(input, LookupMode.SUBDOMAINS).isValid(), "Should reject: " + input);
        assertFalse(validator.validateForMode(input, LookupMode.CNAME).isValid(), "Should reject: " + input);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "1.1.1.1",
            "8.8.8.8",
            "https://1.1.1.1:443/dns-query",
            "8.8.8.0/24",
            "8.8.8.42/24",
            "1.1.0.0/16",
            "8.0.0.0/8",
            "2606:4700:4700::1111",
            "[2001:4860:4860::8888]:443"
    })
    void validPublicIpsAndSupportedCidrsPassRdns(String input) {
        ValidationResult res = validator.validateForMode(input, LookupMode.RDNS);
        assertTrue(res.isValid(), "Expected valid rDNS target for " + input + " but got: " + res.reason());
        assertTrue(res.isIpOrCidr());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "example.com",
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.254",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.1.2.3",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.10",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.5",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "0177.0.0.1",
            "999.1.1.1",
            "8.8.8.0/25",
            "8.8.8.8/32",
            "8.8.0.0/12",
            "10.0.0.0/8",
            "192.168.0.0/16",
            "172.16.0.0/16",
            "127.0.0.0/8",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fe80::1%eth0",
            "2001:db8::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:1.1.1.1",
            "2606:4700::/32"
    })
    void invalidOrNonPublicIpsAreBlockedForRdns(String input) {
        ValidationResult res = validator.validateForMode(input, LookupMode.RDNS);
        assertFalse(res.isValid(), "Should reject rDNS input: " + input);
    }

    @Test
    void wildcardAndUnderscoreResultHelpersWork() {
        DomainValidator dv = validator.domainValidator();
        assertTrue(DomainValidator.isWildcardDomain("*.cloud.google.com"));
        assertFalse(dv.isHttpActionableHost("*.cloud.google.com"));
        assertEquals("google.com", dv.extractApexFromResultDomain("*.cloud.google.com"));

        assertTrue(DomainValidator.hasUnderscoreLabel("_dmarc.api.github.com"));
        assertFalse(dv.isHttpActionableHost("_dmarc.api.github.com"));
        assertEquals("github.com", dv.extractApexFromResultDomain("_dmarc.api.github.com"));

        assertTrue(dv.isHttpActionableHost("blog.thc.org"));
    }

    @Test
    void optionalFiltersValidateProperly() {
        assertTrue(validator.validateOptionalApexFilter("").isValid());
        assertTrue(validator.validateOptionalApexFilter("google.com").isValid());
        assertFalse(validator.validateOptionalApexFilter("sub.google.com").isValid());
        assertFalse(validator.validateOptionalApexFilter("bad.local").isValid());

        assertEquals(List.of("com", "org"), validator.parseAndValidateTlds(" .COM , org , com "));
        assertThrows(IllegalArgumentException.class, () -> validator.parseAndValidateTlds("com,notarealtldxyz"));
    }
}
