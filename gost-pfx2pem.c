/* Extract the private key and its certificate from a PFX, as unencrypted PEM.
 * Usage: gost-pfx2pem in.pfx out.key out.crt   (PFX password on stdin, one line)
 *
 * Exists because gostprov needs to run inside OpenSSL 3, and Arch's openssl-3 package has no
 * command line tool. The gost provider comes from OPENSSL_CONF. */
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>

static int fail(const char *what)
{
	fprintf(stderr, "gost-pfx2pem: %s\n", what);
	ERR_print_errors_fp(stderr);
	return 1;
}

int main(int argc, char **argv)
{
	char password[1024] = "";
	EVP_PKEY *key = NULL;
	X509 *cert = NULL;
	BIO *in, *out;
	PKCS12 *p12;

	if (argc != 4)
		return fail("usage: gost-pfx2pem in.pfx out.key out.crt");
	if (!fgets(password, sizeof(password), stdin))
		return fail("no password on stdin");
	password[strcspn(password, "\n")] = '\0';

	in = BIO_new_file(argv[1], "rb");
	p12 = in ? d2i_PKCS12_bio(in, NULL) : NULL;
	if (!p12)
		return fail("cannot read the PFX file");
	/* picks the certificate that belongs to the key */
	if (!PKCS12_parse(p12, password, &key, &cert, NULL))
		return fail("cannot decrypt the PFX (wrong password?)");
	OPENSSL_cleanse(password, sizeof(password));
	if (!key || !cert)
		return fail("the PFX has no private key with a matching certificate");
	if (X509_check_private_key(cert, key) != 1)
		return fail("private key does not match the certificate");

	out = BIO_new_file(argv[2], "w");
	if (!out || !PEM_write_bio_PrivateKey(out, key, NULL, NULL, 0, NULL, NULL) || !BIO_free(out))
		return fail("cannot write the key");
	out = BIO_new_file(argv[3], "w");
	if (!out || !PEM_write_bio_X509(out, cert) || !BIO_free(out))
		return fail("cannot write the certificate");
	return 0;
}
