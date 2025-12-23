from rest_framework import serializers
from django.contrib.auth.models import User
from django.contrib.auth.signals import user_logged_in
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer
from .models import UserSessionLog

class CustomTokenObtainPairSerializer(TokenObtainPairSerializer):
    def validate(self, attrs):
        data = super().validate(attrs)
        # attrs contains 'username' and 'password'
        # self.user is available after super().validate() if successfully authenticated
        if self.user:
            user_logged_in.send(sender=self.user.__class__, request=self.context.get('request'), user=self.user)
        return data

class RegisterSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['username', 'email', 'password']
        extra_kwargs = {'password': {'write_only': True}}

    def create(self, validated_data):
        user = User.objects.create_user(
            username=validated_data['username'],
            email=validated_data.get('email'),
            password=validated_data['password']
        )
        return user

class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['id', 'username', 'email']

class UserSessionLogSerializer(serializers.ModelSerializer):
    class Meta:
        model = UserSessionLog
        fields = ('id', 'login_time', 'logout_time', 'duration')
