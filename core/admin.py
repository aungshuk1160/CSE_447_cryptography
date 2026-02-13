from django.contrib import admin

from .models import Post, UserKeys, UserProfile


@admin.register(UserProfile)
class UserProfileAdmin(admin.ModelAdmin):
    list_display = ("id", "user_id", "created_at")
    search_fields = ("user__username", "username_hash", "email_hash")


@admin.register(UserKeys)
class UserKeysAdmin(admin.ModelAdmin):
    list_display = ("id", "user_id", "active", "created_at")


@admin.register(Post)
class PostAdmin(admin.ModelAdmin):
    list_display = ("id", "author_id", "created_at", "updated_at")


