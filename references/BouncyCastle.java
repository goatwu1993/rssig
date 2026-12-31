import java.io.ByteArrayInputStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.Provider;
import java.security.Security;
import java.security.cert.CRL;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXCertPathChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pkix.jcajce.X509RevocationChecker;
import org.bouncycastle.tsp.TSPUtil;
import org.bouncycastle.tsp.TimeStampToken;

/**
 * TEST-T084: ask Bouncy Castle about each part `rssig-references extract`
 * wrote, as references/openssl.c asks libcrypto, with the same answers.
 *
 * <p>Usage: BouncyCastle &lt;directory&gt;.
 */
public final class BouncyCastle {
    private static final Provider PROVIDER = new BouncyCastleProvider();
    private static Path directory;

    /** A part refused at a step, for a reason. */
    private static final class Refused extends Exception {
        final String step;

        Refused(String step, String reason) {
            super(reason);
            this.step = step;
        }
    }

    /**
     * The driver itself failed: no answer of Bouncy Castle, so it ends the
     * run. An Error, which neither `step` nor Bouncy Castle catches.
     */
    private static final class Broken extends Error {
        Broken(Throwable cause) {
            super(cause);
        }
    }

    private interface Check {
        void run() throws Exception;
    }

    /** Run a step; an exception of Bouncy Castle there is its refusal. */
    private static void step(String step, Check check) throws Refused {
        try {
            check.run();
        } catch (Refused refused) {
            throw refused;
        } catch (Exception error) {
            Throwable cause = error;
            while (cause.getCause() != null) {
                cause = cause.getCause();
            }
            throw new Refused(step, cause.getClass().getSimpleName() + ": " + cause.getMessage());
        }
    }

    private static byte[] blob(String name) {
        try {
            return Files.readAllBytes(directory.resolve("blobs").resolve(name));
        } catch (java.io.IOException missing) {
            throw new Broken(missing);
        }
    }

    /** Each root or CRL of a list; one that cannot be read is left out. */
    private static List<Object> load(String names, boolean crls) throws Exception {
        List<Object> found = new ArrayList<>();
        CertificateFactory factory = CertificateFactory.getInstance("X.509", PROVIDER);
        for (String name : names.split(",")) {
            if (name.isEmpty()) {
                continue;
            }
            ByteArrayInputStream in = new ByteArrayInputStream(blob(name));
            try {
                found.addAll(crls ? factory.generateCRLs(in) : factory.generateCertificates(in));
            } catch (java.security.GeneralSecurityException | RuntimeException unreadable) {
                continue;
            }
        }
        return found;
    }

    private static X509CertificateHolder certificateOf(SignerInformation signer, Collection<X509CertificateHolder> all)
            throws Refused {
        for (X509CertificateHolder holder : all) {
            if (signer.getSID().match(holder)) {
                return holder;
            }
        }
        throw new Refused("signature", "no certificate of the signer");
    }

    private static SignerInformationVerifier verifier(X509CertificateHolder holder) throws Exception {
        return new JcaSimpleSignerInfoVerifierBuilder().setProvider(PROVIDER).build(holder);
    }

    private static void trust(String[] field, X509CertificateHolder leaf, Collection<X509CertificateHolder> others)
            throws Refused {
        PKIXBuilderParameters[] asked = new PKIXBuilderParameters[1];
        step("path", () -> {
            JcaX509CertificateConverter converter = new JcaX509CertificateConverter().setProvider(PROVIDER);
            Set<TrustAnchor> anchors = new HashSet<>();
            for (Object root : load(field[6], false)) {
                anchors.add(new Root((X509Certificate) root, anchors.size()));
            }
            if (anchors.isEmpty()) {
                throw new Refused("path", "no trust anchor");
            }
            List<Certificate> store = new ArrayList<>();
            for (X509CertificateHolder holder : others) {
                try {
                    store.add(converter.getCertificate(holder));
                } catch (java.security.GeneralSecurityException | RuntimeException unreadable) {
                    continue;
                }
            }
            X509Certificate target = converter.getCertificate(leaf);
            store.add(target);
            X509CertSelector selector = new X509CertSelector();
            selector.setCertificate(target);
            PKIXBuilderParameters parameters = new PKIXBuilderParameters(anchors, selector);
            parameters.setRevocationEnabled(false);
            parameters.setDate(date(field[8]));
            parameters.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(store)));
            CertPathBuilder.getInstance("PKIX", PROVIDER).build(parameters);
            asked[0] = parameters;
        });
        if (!field[11].equals("1")) {
            return;
        }
        step("revocation", () -> {
            List<Object> crls = load(field[7], true);
            X509RevocationChecker checker = new X509RevocationChecker.Builder(asked[0].getTrustAnchors())
                    .addCrls(CertStore.getInstance("Collection", new CollectionCertStoreParameters(crls)))
                    .setDate(date(field[9]))
                    .usingProvider(PROVIDER)
                    .build();
            // Built again, since a revoked path does not end its search.
            asked[0].addCertPathChecker(new AtItsTime(checker, date(field[9])));
            CertPathBuilder.getInstance("PKIX", PROVIDER).build(asked[0]);
        });
    }

    /**
     * A configured root, at its place in the command: Java asks the roots in
     * the order of a hash that differs between runs, and Bouncy Castle takes
     * the first that fits.
     */
    private static final class Root extends TrustAnchor {
        private final int place;

        Root(X509Certificate certificate, int place) {
            super(certificate, null);
            this.place = place;
        }

        @Override
        public int hashCode() {
            return place;
        }

        @Override
        public boolean equals(Object other) {
            return this == other;
        }
    }

    /**
     * Bouncy Castle's own checker, its clock at the case's time: it refuses a
     * time after the machine's, and reads that clock again for each path.
     */
    private static final class AtItsTime extends PKIXCertPathChecker {
        private final X509RevocationChecker checker;
        private final Date now;

        AtItsTime(X509RevocationChecker checker, Date now) {
            this.checker = checker;
            this.now = now;
        }

        @Override
        public void init(boolean forward) throws CertPathValidatorException {
            checker.init(forward);
            try {
                Field clock = X509RevocationChecker.class.getDeclaredField("currentDate");
                clock.setAccessible(true);
                clock.set(checker, now);
            } catch (ReflectiveOperationException changed) {
                throw new Broken(changed);
            }
        }

        @Override
        public boolean isForwardCheckingSupported() {
            return checker.isForwardCheckingSupported();
        }

        @Override
        public Set<String> getSupportedExtensions() {
            return checker.getSupportedExtensions();
        }

        @Override
        public void check(Certificate certificate, Collection<String> unresolved) throws CertPathValidatorException {
            checker.check(certificate, unresolved);
        }

        @Override
        public Object clone() {
            return this;
        }
    }

    private static Date date(String seconds) {
        return new Date(Long.parseLong(seconds) * 1000);
    }

    private static CMSSignedData signedData(String cms, String content) throws Exception {
        return content.equals("-")
                ? new CMSSignedData(blob(cms))
                : new CMSSignedData(new CMSProcessableByteArray(blob(content)), blob(cms));
    }

    private static void judge(String[] field) throws Refused {
        List<X509CertificateHolder> others = new ArrayList<>();
        X509CertificateHolder[] leaf = new X509CertificateHolder[1];
        step("signature", () -> {
            switch (field[1]) {
                case "token": {
                    TimeStampToken token = new TimeStampToken(new CMSSignedData(blob(field[2])));
                    others.addAll(token.getCertificates().getMatches(null));
                    try {
                        others.addAll(new CMSSignedData(blob(field[5])).getCertificates().getMatches(null));
                    } catch (Exception unreadable) {
                        // The signature's own part reports it.
                    }
                    SignerInformation signer = token.toCMSSignedData().getSignerInfos().iterator().next();
                    leaf[0] = certificateOf(signer, others);
                    token.validate(verifier(leaf[0]));
                    byte[] imprint = MessageDigest
                            .getInstance(token.getTimeStampInfo().getMessageImprintAlgOID().getId(), PROVIDER)
                            .digest(blob(field[3]));
                    if (!MessageDigest.isEqual(imprint, token.getTimeStampInfo().getMessageImprintDigest())) {
                        throw new Refused("signature", "message imprint mismatch");
                    }
                    break;
                }
                case "counter": {
                    // Bouncy Castle reads a countersignature from its signer.
                    CMSSignedData outer = new CMSSignedData(blob(field[5]));
                    others.addAll(outer.getCertificates().getMatches(null));
                    List<SignerInformation> signers = new ArrayList<>(outer.getSignerInfos().getSigners());
                    // The one this part is about, known by its signature.
                    byte[] asked = new CMSSignedData(blob(field[2])).getSignerInfos().iterator().next().getSignature();
                    SignerInformation signer = null;
                    for (SignerInformation one : signers.get(Integer.parseInt(field[4])).getCounterSignatures()) {
                        if (MessageDigest.isEqual(asked, one.getSignature())) {
                            signer = one;
                        }
                    }
                    if (signer == null) {
                        throw new Broken(new IllegalStateException("part " + field[0] + ": no such countersignature"));
                    }
                    leaf[0] = certificateOf(signer, others);
                    if (!signer.verify(verifier(leaf[0]))) {
                        throw new Refused("signature", "signature does not verify");
                    }
                    break;
                }
                default: {
                    CMSSignedData signed = signedData(field[2], field[3]);
                    others.addAll(signed.getCertificates().getMatches(null));
                    List<SignerInformation> signers = new ArrayList<>(signed.getSignerInfos().getSigners());
                    if (signers.isEmpty()) {
                        throw new Refused("signature", "no signer");
                    }
                    for (SignerInformation signer : signers) {
                        if (!signer.verify(verifier(certificateOf(signer, others)))) {
                            throw new Refused("signature", "signature does not verify");
                        }
                    }
                    leaf[0] = certificateOf(signers.get(Integer.parseInt(field[4])), others);
                }
            }
        });
        if (field[10].equals("1")) {
            trust(field, leaf[0], others);
            if (field[1].equals("counter")) {
                step("usage", () -> TSPUtil.validateCertificate(leaf[0]));
            }
        }
    }

    public static void main(String[] arguments) throws Exception {
        directory = Path.of(arguments[0]);
        Security.addProvider(PROVIDER);
        java.util.logging.LogManager.getLogManager().reset();
        List<String> jobs = Files.readAllLines(directory.resolve("jobs.tsv"), StandardCharsets.UTF_8);
        List<String> answers = Collections.synchronizedList(new ArrayList<>());
        jobs.parallelStream().forEach(job -> {
            String[] field = job.split("\t", -1);
            if (field.length != 13) {
                throw new IllegalStateException("a job without its columns");
            }
            String answer = "accept\t-";
            try {
                judge(field);
            } catch (Refused refused) {
                answer = refused.step + "\t" + String.valueOf(refused.getMessage()).replaceAll("\\s+", " ");
            }
            answers.add(field[0] + "\t" + answer);
        });
        System.out.println(String.join("\n", answers));
    }
}
