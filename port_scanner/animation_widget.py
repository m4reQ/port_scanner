from PyQt6.QtOpenGLWidgets import QOpenGLWidget
from PyQt6.QtCore import QElapsedTimer
from collections.abc import Buffer, Iterable
import array
import pathlib
from pyglm import glm
import dataclasses
import random

import OpenGL
OpenGL.FORWARD_COMPATIBLE_ONLY = True
OpenGL.ERROR_ON_COPY = True
OpenGL.CONTEXT_CHECKING = False
OpenGL.ERROR_CHECKING = False

from OpenGL import GL

_UINT_SIZE = 4
_FLOAT_SIZE = 4
_VERTEX_SIZE = _FLOAT_SIZE * (3 + 3)
_INSTANCE_SIZE = _FLOAT_SIZE * (16 + 4)
_VERTICES = array.array('f', [
    -1.0, -1.0,  1.0, 1.0, 0.0, 0.0,
     1.0, -1.0,  1.0, 0.0, 1.0, 0.0,
     1.0,  1.0,  1.0, 0.0, 0.0, 1.0,
    -1.0,  1.0,  1.0, 1.0, 1.0, 1.0,
    -1.0, -1.0, -1.0, 1.0, 0.0, 0.0,
     1.0, -1.0, -1.0, 0.0, 1.0, 0.0,
     1.0,  1.0, -1.0, 0.0, 0.0, 1.0,
    -1.0,  1.0, -1.0, 1.0, 1.0, 1.0,
]).tobytes()
_INDICES = array.array('I', [
    0, 1, 2,
    2, 3, 0,
    1, 5, 6,
    6, 2, 1,
    7, 6, 5,
    5, 4, 7,
    4, 0, 3,
    3, 7, 4,
    4, 5, 1,
    1, 0, 4,
    3, 2, 6,
    6, 7, 3
]).tobytes()
_DEG_PER_SEC = 20.0

@dataclasses.dataclass(slots=True)
class _InstanceData:
    color: glm.vec4
    transform: glm.mat4

@dataclasses.dataclass(slots=True)
class _Object:
    color: glm.vec4
    current_rotation: float
    current_position: glm.vec3
    rotation_dir: float

class AnimationWidget(QOpenGLWidget):
    def __init__(self, parent) -> None:
        super().__init__(parent)

        self.vao = 0
        self.vertex_buffer = 0
        self.instance_buffer = 0
        self.ibo = 0
        self.program = 0
        self.instances = list[_InstanceData]()

        self.view = glm.mat4(1.0)
        self.projection = glm.mat4(1.0)
        self.current_rotation = 0.0

        self.timer = QElapsedTimer()
        self.timer.start()

        self.objects = list[_Object]()
        self.max_objects = 25
        self.time_since_last_object_added = 0.0

    def initializeGL(self) -> None:
        self.vertex_buffer = _create_buffer(_VERTEX_SIZE * 512, _VERTICES)
        self.instance_buffer = _create_buffer(_INSTANCE_SIZE * 512)
        self.ibo = _create_buffer(_UINT_SIZE * 512, _INDICES)
        self.vao = _create_vertex_array(
            self.vertex_buffer,
            self.instance_buffer,
            self.ibo)
        self.program = _create_program([
            (pathlib.Path('.', 'shaders', 'animation.vert'), GL.GL_VERTEX_SHADER),
            (pathlib.Path('.', 'shaders', 'animation.frag'), GL.GL_FRAGMENT_SHADER)])

    def paintGL(self) -> None:
        frame_time = self.timer.restart() / 1000.0
        self.time_since_last_object_added += frame_time

        # animate
        if len(self.objects) <= self.max_objects and self.time_since_last_object_added >= 0.5:
            self.time_since_last_object_added = 0
            self.objects.append(
                _Object(
                    _random_color(),
                    glm.radians(random.random() * 45.0),
                    glm.vec3(random.uniform(-0.5, 0.5), 1.5, -2.0),
                    random.choice([-1.0, 1.0])))
            
        to_remove = list[_Object]()
        for obj in self.objects:
            if obj.current_position.y < -2.0:
                to_remove.append(obj)
            else:
                obj.current_position.y -= frame_time * 0.5
                obj.current_rotation += glm.radians(random.random() * 25.0 * frame_time * obj.rotation_dir)

                self.instances.append(
                    _InstanceData(
                        obj.color,
                        glm.scale(
                            glm.rotate(
                                glm.translate(
                                    glm.identity(glm.mat4),
                                    obj.current_position),
                                obj.current_rotation,
                                glm.vec3(1.0)),
                            glm.vec3(0.15, 0.15, 0.15))))

        for obj in to_remove:
            self.objects.remove(obj)

        # render
        for idx, instance in enumerate(self.instances):
            GL.glNamedBufferSubData(
                self.instance_buffer,
                idx * _INSTANCE_SIZE,
                _FLOAT_SIZE * 4,
                glm.value_ptr(instance.color))
            GL.glNamedBufferSubData(
                self.instance_buffer,
                idx * _INSTANCE_SIZE + 4 * _FLOAT_SIZE,
                _FLOAT_SIZE * 16,
                glm.value_ptr(instance.transform))

        GL.glPolygonMode(GL.GL_FRONT_AND_BACK, GL.GL_LINE)

        GL.glEnable(GL.GL_MULTISAMPLE)
        
        GL.glEnable(GL.GL_DEPTH_TEST)
        GL.glDepthFunc(GL.GL_LESS)

        GL.glClearColor(0.0, 0.0, 0.0, 1.0)
        GL.glClear(GL.GL_COLOR_BUFFER_BIT | GL.GL_DEPTH_BUFFER_BIT)

        GL.glUseProgram(self.program)
        GL.glUniformMatrix4fv(0, 1, False, glm.value_ptr(self.view))
        GL.glUniformMatrix4fv(1, 1, False, glm.value_ptr(self.projection))

        GL.glBindVertexArray(self.vao)

        GL.glDrawElementsInstanced(GL.GL_TRIANGLES, 36, GL.GL_UNSIGNED_INT, None, len(self.instances))

        self.instances.clear()

        self.update()

    def resizeGL(self, width: int, height: int) -> None:
        GL.glViewport(0, 0, width, height)
        GL.glScissor(0, 0, width, height)

        self.projection = glm.perspective(glm.radians(45.0), width / height, 0.01, 10.0)

def _configure_vertex_attrib(vao: int, index: int, binding: int, size: int, type: int, is_normalized: bool, offset: int) -> None:
    GL.glEnableVertexArrayAttrib(vao, index)
    GL.glVertexArrayAttribBinding(vao, index, binding)
    GL.glVertexArrayAttribFormat(vao, index, size, type, is_normalized, offset)

def _configure_buffer(vao: int, buffer: int, binding: int, stride: int, divisor: int) -> None:
    GL.glVertexArrayVertexBuffer(vao, binding, buffer, 0, stride)
    GL.glVertexArrayBindingDivisor(vao, binding, divisor)

def _create_vertex_array(vertex_buffer: int, instance_buffer: int, ibo: int) -> int:
    vao = GL.GLuint()
    GL.glCreateVertexArrays(1, vao)
    GL.glVertexArrayElementBuffer(vao, ibo)
    _configure_buffer(vao, vertex_buffer, 0, _VERTEX_SIZE, 0)
    _configure_buffer(vao, instance_buffer, 1, _INSTANCE_SIZE, 1)
    
    _configure_vertex_attrib(vao, 0, 0, 3, GL.GL_FLOAT, False, 0)
    _configure_vertex_attrib(vao, 1, 1, 4, GL.GL_FLOAT, False, 0)

    # transform
    _configure_vertex_attrib(vao, 2, 1, 4, GL.GL_FLOAT, False, _FLOAT_SIZE * 4)
    _configure_vertex_attrib(vao, 3, 1, 4, GL.GL_FLOAT, False, _FLOAT_SIZE * 8)
    _configure_vertex_attrib(vao, 4, 1, 4, GL.GL_FLOAT, False, _FLOAT_SIZE * 12)
    _configure_vertex_attrib(vao, 5, 1, 4, GL.GL_FLOAT, False, _FLOAT_SIZE * 16)

    return vao.value

def _create_buffer(size: int, data: Buffer | None = None) -> int:
    buffer = GL.GLuint()
    GL.glCreateBuffers(1, buffer)
    GL.glNamedBufferStorage(
        buffer,
        size,
        data,
        GL.GL_DYNAMIC_STORAGE_BIT if data is None else 0)

    return buffer.value

def _create_and_attach_shader(program: int, type: int, source: str) -> None:
    shader = GL.glCreateShader(type)
    GL.glShaderSource(shader, source.encode('ansi'))
    
    GL.glCompileShader(shader)

    info_log = GL.glGetShaderInfoLog(shader)
    if info_log:
        raise RuntimeError(f'Failed to compile shader: {info_log}')
    
    GL.glAttachShader(program, shader)

def _detach_and_delete_shaders(program: int) -> None:
    for shader in GL.glGetAttachedShaders(program):
        GL.glDetachShader(program, shader)
        GL.glDeleteShader(shader)

def _create_program(shaders: Iterable[tuple[pathlib.Path, int]]) -> int:
    program = GL.glCreateProgram()

    for (shader_source, shader_type) in shaders:
        _create_and_attach_shader(program, shader_type, shader_source.read_text())

    GL.glLinkProgram(program)

    info_log = GL.glGetProgramInfoLog(program)
    if info_log:
        raise RuntimeError(f'Failed to link program: {info_log}')
    
    _detach_and_delete_shaders(program)

    return program

def _random_color(opaque: bool = True) -> glm.vec4:
    return glm.vec4(
        random.uniform(0.5, 1.0),
        random.uniform(0.5, 1.0),
        random.uniform(0.5, 1.0),
        1.0 if opaque else random.uniform(0.5, 1.0))

def _random_vec3(min: float, max: float) -> glm.vec3:
    return glm.vec3(
        random.random() * (max - min) + min,
        random.random() * (max - min) + min,
        random.random() * (max - min) + min)