export const config={
  "name": "PATCHQUORUM",
  "file": "PatchQuorum",
  "headline": "A patch claim needs evidence.",
  "description": "Evaluate whether an exact Ubuntu package version is supported by OSV and an official Ubuntu security notice. Preserve scope-specific evidence and revision history.",
  "source": "https://ubuntu.com/security/notices",
  "warning": "A supported patch claim is not a security certification. Check the installed build, configuration and current vendor guidance.",
  "fields": [
    {
      "key": "osv_id",
      "label": "OSV vulnerability ID",
      "placeholder": "Exact OSV record ID",
      "max": 100
    },
    {
      "key": "cve",
      "label": "CVE",
      "placeholder": "CVE-YYYY-NNNN",
      "max": 32
    },
    {
      "key": "usn",
      "label": "Ubuntu security notice",
      "placeholder": "USN-NNNN-N",
      "max": 32
    },
    {
      "key": "ecosystem",
      "label": "OSV ecosystem",
      "placeholder": "Ubuntu:22.04:LTS",
      "max": 60
    },
    {
      "key": "package",
      "label": "Source package",
      "placeholder": "Exact package name",
      "max": 100
    },
    {
      "key": "version",
      "label": "Package version",
      "placeholder": "Exact fixed version, including epoch",
      "max": 100
    }
  ]
};
