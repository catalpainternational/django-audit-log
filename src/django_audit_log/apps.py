from django.apps import AppConfig


class DjangoAuditLogConfig(AppConfig):
    name = "django_audit_log"
    verbose_name = "Audit log"
    default_auto_field = "django.db.models.BigAutoField"
