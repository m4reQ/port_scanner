#version 450 core

layout(location=0) in vec3 aPos;
layout(location=1) in vec4 aColor;
layout(location=2) in mat4 aTransform;

out vec4 vsColor;

layout(location=0) uniform mat4 uView;
layout(location=1) uniform mat4 uProjection;

void main()
{
    vsColor = aColor;
    gl_Position = uProjection * uView * aTransform * vec4(aPos, 1.0);
}